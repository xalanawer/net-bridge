// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xalanawer/net-bridge/internal/sniauth"
)

// This listener is independent of the public Full VPS allowlist relay.
// CONNECT authenticates a fixed service, never an arbitrary destination.
// Only the inner browser ClientHello supplies the upstream hostname.
type selfHostIngress struct {
	tlsConfig *tls.Config
	tokens    map[string]string
}

type ingressStream struct {
	*tls.Conn
	reader *bufio.Reader
}

func (s *ingressStream) Read(p []byte) (int, error) { return s.reader.Read(p) }

func (g *selfHostIngress) authorize(ctx context.Context, conn net.Conn) relayStream {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	secure := tls.Server(conn, g.tlsConfig)
	if secure.HandshakeContext(ctx) != nil {
		return nil
	}
	limited := &io.LimitedReader{R: secure, N: 8192}
	reader := bufio.NewReader(limited)
	req, err := http.ReadRequest(reader)
	if err != nil || req.Method != http.MethodConnect || req.RequestURI != sniauth.Target ||
		req.Host != sniauth.Target || req.ContentLength != 0 || len(req.TransferEncoding) > 0 {
		return nil
	}
	values := req.Header.Values("Proxy-Authorization")
	if len(values) != 1 {
		return nil
	}
	req.Header.Set("Authorization", values[0])
	name, token, ok := req.BasicAuth()
	expected, found := g.tokens[name]
	if !ok || !found || !hmac.Equal([]byte(token), []byte(expected)) {
		return nil
	}
	if _, err = io.WriteString(secure, "HTTP/1.1 200 Connection Established\r\n"+sniauth.Marker+": 1\r\n\r\n"); err != nil {
		return nil
	}
	limited.N = 1 << 62
	return &ingressStream{secure, reader}
}

func runSelfHostSNI(limit, perIP int, idle time.Duration, check bool) error {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return errors.New("missing credentials directory")
	}
	config, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return err
	}
	var setup struct {
		Listen string
		Auth   struct {
			Type     string
			Userpass map[string]string
		}
	}
	if json.Unmarshal(config, &setup) != nil || setup.Auth.Type != "userpass" {
		return errors.New("invalid Self-Hosted configuration")
	}
	bind, err := netip.ParseAddrPort(setup.Listen)
	if err != nil || !bind.Addr().Is4() || !bind.Addr().IsUnspecified() || bind.Port() == 0 || bind.Port() == 28054 {
		return errors.New("invalid Self-Hosted listener")
	}
	ipText, err := os.ReadFile(filepath.Join(dir, "public-ip"))
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(ipText)))
	if err != nil || !ip.Is4() || !publicAddress(ip) {
		return errors.New("invalid Self-Hosted address")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"))
	if err != nil {
		return err
	}
	if cert.Leaf == nil || cert.Leaf.VerifyHostname(ip.String()) != nil {
		return errors.New("wrong Self-Hosted certificate")
	}
	gate := &selfHostIngress{tlsConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}}, tokens: map[string]string{}}
	for name, pass := range setup.Auth.Userpass {
		user, token, ok := sniauth.Credentials(name + ":" + pass)
		if !ok || user != name {
			return errors.New("invalid Self-Hosted account")
		}
		gate.tokens[name] = token
	}
	if len(gate.tokens) == 0 {
		return errors.New("no Self-Hosted accounts")
	}
	local, err := localAddresses()
	if err != nil || check {
		return err
	}
	var policy atomic.Pointer[routes]
	policy.Store(&routes{ip4: ip})
	var localPtr atomic.Pointer[map[netip.Addr]bool]
	localPtr.Store(&local)
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, "127.0.0.1:28054")
	}}
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(bind))
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var wg sync.WaitGroup
	relay := sniRelay{ingress: gate, routes: &policy, resolver: resolver, local: &localPtr, shutdown: ctx, wg: &wg,
		connections: make(chan struct{}, limit), maxPerIP: perIP, idleTimeout: idle}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	err = relay.accept(listener)
	cancel()
	wg.Wait()
	return err
}
