// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/netutil"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	selfHost := flag.Bool("selfhost-sni", false, "authenticated SNI relay using systemd Self-Hosted credentials")
	rules := flag.String("rules", "routes.json", "JSON for SNI allowlist and DNS rules")
	dnsBind := flag.String("doh-bind", "127.0.0.1:18053", "loopback HTTP backend for the TLS frontend")
	sniBind := flag.String("sni-bind", "127.0.0.1:18443", "TCP SNI bind address")
	upstream := flag.String("upstream", "127.0.0.1:18054", "loopback cached DNS backend")
	credential := flag.String("credential", "", "file containing a 64-digit hexadecimal DoH token")
	plain := flag.Bool("allow-plain-doh", false, "bare /dns-query behind a trusted ACL or in local staging")
	publish := flag.Bool("publish", false, "enable advertised address rewrites after public SNI verification")
	check := flag.Bool("check", false, "validate options and rules without binding ports")
	maxSNIConns := flag.Int("max-sni-conns", 256, "maximum concurrent SNI relay connections")
	maxPerIP := flag.Int("max-per-ip", defaultMaxPerIP, "maximum concurrent SNI connections per client IP")
	maxDoHActive := flag.Int("max-doh-active", 32, "maximum concurrent DoH upstream lookups")
	maxDoHConns := flag.Int("max-doh-conns", 64, "maximum concurrent DoH HTTP connections")
	sniIdleTimeout := flag.Duration("sni-idle-timeout", 10*time.Minute, "idle timeout for relayed TLS streams")
	metricsInterval := flag.Duration("metrics-interval", 0, "log privacy-safe aggregate counts, 0 to disable")
	flag.Parse()

	if *maxSNIConns < 1 || *maxSNIConns > 65535 {
		return errors.New("max-sni-conns must be between 1 and 65535")
	}
	if *maxPerIP < 1 || *maxPerIP > 65535 {
		return errors.New("max-per-ip must be between 1 and 65535")
	}
	if *maxDoHActive < 1 || *maxDoHActive > 512 || *maxDoHConns < *maxDoHActive || *maxDoHConns > 4096 {
		return errors.New("invalid DoH concurrency limits")
	}
	if *sniIdleTimeout <= 0 {
		return errors.New("sni-idle-timeout must be positive")
	}
	if *metricsInterval != 0 && *metricsInterval < time.Second {
		return errors.New("metrics-interval must be 0 or at least 1s")
	}

	if *selfHost {
		return runSelfHostSNI(*maxSNIConns, *maxPerIP, *sniIdleTimeout, *check)
	}
	bindDNS, err := netip.ParseAddrPort(*dnsBind)
	if err != nil || !bindDNS.Addr().IsLoopback() || bindDNS.Port() == 0 || bindDNS.Addr().Zone() != "" {
		return errors.New("DoH backend must bind a loopback address")
	}
	bindSNI, err := netip.ParseAddrPort(*sniBind)
	if err != nil || bindSNI.Port() == 0 || (bindDNS.Port() == bindSNI.Port() &&
		(bindSNI.Addr().IsUnspecified() || bindSNI.Addr().Unmap() == bindDNS.Addr().Unmap())) {
		return errors.New("SNI bind must be a separate IP and non-zero port")
	}
	resolver, err := netip.ParseAddrPort(*upstream)
	if err != nil || !resolver.Addr().IsLoopback() || resolver.Port() == 0 || resolver.Addr().Zone() != "" ||
		(resolver.Port() == bindDNS.Port() && resolver.Addr().Unmap() == bindDNS.Addr().Unmap()) ||
		(resolver.Port() == bindSNI.Port() && (bindSNI.Addr().IsUnspecified() || resolver.Addr().Unmap() == bindSNI.Addr().Unmap())) {
		return errors.New("DNS upstream must be a separate loopback listener")
	}
	path, err := dohPath(*plain, *credential)
	if err != nil {
		return err
	}
	read := func() (*routes, error) {
		config, err := loadRoutes(*rules, bindSNI.Addr().IsLoopback())
		if err == nil && !*publish && (config.ip4.IsValid() || config.ip6.IsValid()) {
			return nil, errors.New("advertised IP requires -publish after public SNI verification")
		}
		return config, err
	}
	config, err := read()
	if err != nil || *check {
		return err
	}
	local, err := localAddresses()
	if err != nil {
		return err
	}

	sniListener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(bindSNI))
	if err != nil {
		return err
	}
	defer sniListener.Close()
	dohListener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(bindDNS))
	if err != nil {
		return err
	}
	defer dohListener.Close()

	var policy atomic.Pointer[routes]
	policy.Store(config)
	var pathPtr atomic.Pointer[string]
	pathPtr.Store(&path)
	var localPtr atomic.Pointer[map[netip.Addr]bool]
	localPtr.Store(&local)

	addressResolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, resolver.String())
	}}
	metrics := &serverMetrics{}
	doh := &http.Server{
		Handler: dohHandler{
			path:     path,
			pathPtr:  &pathPtr,
			upstream: resolver.String(),
			routes:   &policy,
			active:   make(chan struct{}, *maxDoHActive),
			localPtr: &localPtr,
			metrics:  metrics,
		},
		ReadTimeout: 5 * time.Second, WriteTimeout: 12 * time.Second,
		IdleTimeout: 15 * time.Second, MaxHeaderBytes: 96 << 10,
	}
	defer doh.Close()
	var sniWG sync.WaitGroup
	sniShutdownCtx, sniShutdownCancel := context.WithCancel(context.Background())
	defer sniShutdownCancel()
	relay := &sniRelay{
		routes: &policy, local: &localPtr, connections: make(chan struct{}, *maxSNIConns),
		resolver: addressResolver, idleTimeout: *sniIdleTimeout, maxPerIP: *maxPerIP,
		shutdown: sniShutdownCtx, wg: &sniWG, metrics: metrics,
	}
	if *metricsInterval > 0 {
		go func() {
			ticker := time.NewTicker(*metricsInterval)
			defer ticker.Stop()
			for {
				select {
				case <-sniShutdownCtx.Done():
					return
				case <-ticker.C:
					log.Printf("metrics doh_req=%d doh_rewritten=%d doh_plain=%d doh_busy=%d doh_err=%d sni_ok=%d sni_rej=%d sni_ip_rej=%d sni_cap_rej=%d sni_dial_err=%d sni_active=%d",
						metrics.dohRequests.Load(), metrics.dohRewritten.Load(), metrics.dohPlain.Load(),
						metrics.dohBusy.Load(), metrics.dohErrors.Load(), metrics.sniAccepted.Load(),
						metrics.sniRejected.Load(), metrics.sniPerIPRejected.Load(), metrics.sniLimitRejected.Load(),
						metrics.sniDialFailed.Load(), metrics.sniActive.Load())
				}
			}
		}()
	}
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(signals)
	failures := make(chan error, 2)
	go func() {
		if err := doh.Serve(netutil.LimitListener(dohListener, *maxDoHConns)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			failures <- err
		}
	}()
	// Keep the group non-empty until Accept has stopped dispatching
	// connections. Closing a listener does not join its accept loop.
	sniWG.Go(func() {
		if err := relay.accept(sniListener); err != nil {
			failures <- err
		}
	})
	log.Printf("DoH backend at %s, SNI relay at %s", dohListener.Addr(), sniListener.Addr())
	for {
		select {
		case err := <-failures:
			return err
		case event := <-signals:
			if event != syscall.SIGHUP {
				log.Print("shutting down gracefully")
				_ = sniListener.Close()
				sniShutdownCancel()
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = doh.Shutdown(shutdownCtx)
				cancel()
				drained := make(chan struct{})
				go func() {
					sniWG.Wait()
					close(drained)
				}()
				select {
				case <-drained:
				case <-time.After(5 * time.Second):
				}
				return nil
			}
			next, err := read()
			if err != nil {
				log.Printf("rules rejected: %v", err)
			} else {
				policy.Store(next)
				log.Print("rules reloaded")
			}
			if updatedLocal, err := localAddresses(); err == nil {
				localPtr.Store(&updatedLocal)
			}
			if !*plain && *credential != "" {
				if updatedPath, err := dohPath(*plain, *credential); err == nil {
					pathPtr.Store(&updatedPath)
				} else {
					log.Printf("credential reload rejected: %v", err)
				}
			}
		}
	}
}

func dohPath(plain bool, credential string) (string, error) {
	if plain && credential == "" {
		return "/dns-query", nil
	}
	if plain || credential == "" {
		return "", errors.New("choose either a DoH credential or an explicit trusted-ACL mode")
	}
	data, err := os.ReadFile(credential)
	if err != nil {
		return "", err
	}
	token := strings.ToLower(strings.TrimSpace(string(data)))
	encoded, err := hex.DecodeString(token)
	if err != nil || len(encoded) != 32 {
		return "", errors.New("DoH token must contain 64 hexadecimal digits")
	}
	return fmt.Sprintf("/%s/dns-query", token), nil
}

func localAddresses() (map[netip.Addr]bool, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	result := make(map[netip.Addr]bool)
	for _, addr := range addresses {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil {
			result[prefix.Addr().Unmap()] = true
		}
	}
	return result, nil
}
