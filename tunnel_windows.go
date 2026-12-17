// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Use a NetBridge-specific runtime binary name so third-party VPN clients that
// clean up processes by image name ("sing-box.exe") cannot kill our tunnel core.
const singBoxRuntimeFile = "netbridge-sing-box.exe"

var errAntigravityPortConflict = errors.New("локальный порт Antigravity занят")

var (
	kernel32DLL                 = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsole           = kernel32DLL.NewProc("AttachConsole")
	procFreeConsole             = kernel32DLL.NewProc("FreeConsole")
	procSetConsoleCtrlHandler   = kernel32DLL.NewProc("SetConsoleCtrlHandler")
	dnsapiDLL                   = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache   = dnsapiDLL.NewProc("DnsFlushResolverCache")
	iphlpapiDLL                 = windows.NewLazySystemDLL("iphlpapi.dll")
	procNotifyIpInterfaceChange = iphlpapiDLL.NewProc("NotifyIpInterfaceChange")
	procCancelMibChangeNotify2  = iphlpapiDLL.NewProc("CancelMibChangeNotify2")
)

var (
	secretURLPattern = regexp.MustCompile(`(?i)\b(https?|socks5?|hy2|hysteria2|naive\+https)://[^/\s@]*@`)
	dohTokenPattern  = regexp.MustCompile(`(?i)/[^/?#\s]+/dns-query`)
	invitePattern    = regexp.MustCompile(`(?i)netbridge://[^\s]+`)
	passwordPattern  = regexp.MustCompile(`(?i)\b(owner|friend|guest-[a-z0-9_-]+):[a-z0-9._~+%/=-]{24,}`)
	jsonPassPattern  = regexp.MustCompile(`(?i)"password"\s*:\s*"[^"]*"`)
	queryPassPattern = regexp.MustCompile(`(?i)\bpassword=[^\s&"']+`)
)

func runTunSession(ctx context.Context, req tunStartRequest, runtimeDir, stateDir string, visits chan<- siteVisit, notifyReady func(string, connectionHealth)) error {
	if err := validateLocalToolsDir(req.ToolsDir); err != nil {
		return err
	}
	c := req.Config
	c.logRoutes = req.LogRoutes && visits != nil
	if c.LockLocalProxy {
		if !accessIDPattern.MatchString(req.LocalSecret) {
			return errors.New("неверный идентификатор локального прокси")
		}
		c.localSecret = req.LocalSecret
	}
	c.Transport = "global"
	c.UDP = req.UDP
	c.DiscordUDP = req.DiscordUDP
	c.Access = req.Access
	c.BackupAccess = req.BackupAccess
	if err := stageVerifiedBinariesWithACL(req.ToolsDir, runtimeDir, []verifiedBinary{
		{name: singBox.file, destName: singBoxRuntimeFile, digest: singBoxDigest},
		{name: singBox.sidecar, digest: cronetDigest},
		{name: wintun.file, digest: wintunDigest},
	}, true); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	if err := c.nextFakePool(stateDir, true); err != nil {
		return err
	}
	ipv6 := physicalIPv6Available()
	port, portWarning := availableAntigravityProxyPort(c)
	if note := c.selectSNI(ctx); note != "" {
		portWarning = strings.TrimSpace(portWarning + " " + note)
	}
	if ctx.Err() != nil {
		return nil
	}
	if c.Access != nil && c.BackupAccessID != "" && c.BackupAccess == nil {
		portWarning = strings.TrimSpace(portWarning + " Второй VPS недоступен. Используется только основной сервер.")
	}
	if localRangeConflict() {
		portWarning = strings.TrimSpace(portWarning + " Диапазон TUN или FakeIP пересекается с локальной сетью.")
	}
	err := runSingBoxSession(ctx, c, ipv6, port, portWarning, runtimeDir, stateDir, visits, notifyReady)
	if err == errAntigravityPortConflict && ctx.Err() == nil {
		conflictWarn := strings.TrimSpace(portWarning + " Локальный порт Antigravity (53129) занят другой программой — прокси совместимости отключён.")
		return runSingBoxSession(ctx, c, ipv6, 0, conflictWarn, runtimeDir, stateDir, visits, notifyReady)
	}
	return err
}

func availableAntigravityProxyPort(c config) (int, string) {
	if c.LockLocalProxy {
		return 0, ""
	}
	proxyDomains, _ := domainRules(c.ProxyDomains)
	dnsExact, dnsSuffix, _ := parseDomainRules(c.DNSDomains)
	if c.AccessID != "" || c.Access != nil {
		dnsSuffix = append(dnsSuffix, dnsExact...)
		dnsExact = nil
	}
	if len(selectedAntigravityHostsExactSuffix(dnsExact, dnsSuffix, proxyDomains)) == 0 {
		return 0, ""
	}
	if c.HTTPPort == antigravityProxyPort || c.SOCKSPort == antigravityProxyPort {
		return 0, ""
	}
	listener, err := net.Listen("tcp4", loopback(antigravityPortOrDefault()))
	if err != nil {
		return 0, "Локальный порт Antigravity (53129) занят другой программой — прокси совместимости отключён."
	}
	listener.Close()
	return antigravityProxyPort, ""
}

func antigravityPortOrDefault() int {
	return antigravityProxyPort
}

var (
	netWatchMu      sync.Mutex
	netWatchSignals = map[uintptr]chan struct{}{}
	netWatchNextID  uintptr
	netWatchCB      = syscall.NewCallback(func(callerContext, _, _ uintptr) uintptr {
		netWatchMu.Lock()
		ch := netWatchSignals[callerContext]
		netWatchMu.Unlock()
		if ch != nil {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
		return 0
	})
)

func watchNetworkInterfaceChanges(ctx context.Context) <-chan struct{} {
	ch := make(chan struct{}, 1)
	if procNotifyIpInterfaceChange.Find() != nil || procCancelMibChangeNotify2.Find() != nil {
		return ch
	}
	netWatchMu.Lock()
	netWatchNextID++
	id := netWatchNextID
	netWatchSignals[id] = ch
	netWatchMu.Unlock()

	var handle windows.Handle
	const afUnspec = 0
	r, _, _ := procNotifyIpInterfaceChange.Call(afUnspec, netWatchCB, id, 0, uintptr(unsafe.Pointer(&handle)))
	if r != 0 {
		netWatchMu.Lock()
		delete(netWatchSignals, id)
		netWatchMu.Unlock()
		return ch
	}
	go func() {
		<-ctx.Done()
		_, _, _ = procCancelMibChangeNotify2.Call(uintptr(handle))
		netWatchMu.Lock()
		delete(netWatchSignals, id)
		netWatchMu.Unlock()
	}()
	return ch
}

func runSingBoxSession(ctx context.Context, c config, ipv6 bool, antigravityPort int, startupWarn, runtimeDir, stateDir string, visits chan<- siteVisit, notifyReady func(string, connectionHealth)) (result error) {
	cacheFile := ""
	if stateDir != "" {
		cacheFile = filepath.Join(stateDir, "fakeip-cache.db")
	}
	settings, err := c.tunnelConfigWithOptions(0, ipv6, antigravityPort, cacheFile)
	if err != nil {
		return err
	}
	env, err := sanitizedSystemEnv()
	if err != nil {
		clear(settings)
		return err
	}
	var logTail runtimeLogTail
	cmd := exec.Command(filepath.Join(runtimeDir, singBoxRuntimeFile), "run", "-c", "stdin", "--disable-color")
	cmd.Dir = runtimeDir
	cmd.Env = env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		clear(settings)
		return err
	}
	if c.logRoutes {
		writer := newSiteLogWriter(c, &logTail, visits)
		cmd.Stdout, cmd.Stderr = writer, writer
	} else {
		cmd.Stdout, cmd.Stderr = &logTail, &logTail
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NEW_CONSOLE}
	job, err := startManagedProcess(cmd, true)
	if err != nil {
		_ = stdin.Close()
		clear(settings)
		return err
	}
	defer windows.CloseHandle(job)
	// Feed config once and wipe plaintext credentials from Go heap immediately.
	go func(buf []byte) {
		_, _ = stdin.Write(buf)
		clear(buf)
		_ = stdin.Close()
	}(settings)
	var waitErr error
	exited := make(chan struct{})
	go func() {
		waitErr = cmd.Wait()
		close(exited)
	}()
	ready := false
	legacyDNSReady := false
	deadline := time.Now().Add(22 * time.Second)
	var restoreLegacy func() error
	defer func() {
		result = withTunCleanupError(result, stopTunProcess(cmd, job, exited))
		if restoreLegacy != nil {
			result = withTunCleanupError(result, restoreLegacy())
		}
		flushWindowsDNS()
		for deadline := time.Now().Add(3 * time.Second); tunnelInterfaceReady(); {
			if time.Now().After(deadline) {
				result = errors.Join(result, errors.New("адаптер NetBridge остался активным после остановки sing-box"))
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	tickC := ticker.C
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	netChanged := watchNetworkInterfaceChanges(watchCtx)
	var lastFlush time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-exited:
			detail, truncated := string(logTail.data[:logTail.used]), logTail.truncated
			if !ready && antigravityPort != 0 && strings.Contains(detail, "inbound/http["+antigravityInbound+"]") &&
				strings.Contains(detail, "listen tcp "+loopback(antigravityPort)+": bind:") {
				return errAntigravityPortConflict
			}
			exitErr := formatSingBoxExitError(waitErr, detail, truncated)
			if ready && ctx.Err() == nil && legacyDNSReady {
				return retryableTunExit{exitErr}
			}
			return exitErr
		case <-netChanged:
			if ready && time.Since(lastFlush) >= time.Second {
				flushWindowsDNS()
				lastFlush = time.Now()
			}
		case <-tickC:
			if time.Now().After(deadline) {
				return errors.New("адаптер NetBridge не появился в Windows")
			}
			if !tunnelInterfaceReady() || !localProxyReady(c.HTTPPort) || !localProxyReady(c.SOCKSPort) {
				continue
			}
			proxyDomains, _ := domainRules(c.ProxyDomains)
			dnsExact, dnsSuffix, _ := parseDomainRules(c.DNSDomains)
			if c.AccessID != "" || c.Access != nil {
				dnsSuffix = append(dnsSuffix, dnsExact...)
				dnsExact = nil
			}
			restoreLegacy, err = redirectLegacyDNS(ctx, stateDir, dnsExact, append(dnsSuffix, proxyDomains...))
			legacyDNSReady = err == nil
			var warnings []string
			if startupWarn != "" {
				warnings = append(warnings, startupWarn)
			}
			if err != nil {
				warnings = append(warnings, "Не удалось перенаправить прежние правила DNS Antigravity. Они могут влиять на эти домены. "+err.Error())
			}
			flushWindowsDNS()
			lastFlush = time.Now()
			health := connectionHealth{
				Adapter: healthOK,
				DNS:     healthUnknown,
				TCP:     healthUnknown,
				UDP:     healthDisabled,
				VPS:     healthUnknown,
			}
			if c.UDPEnabled {
				health.UDP = healthUnknown
			}
			{
				// A listening local port can precede URLTest's first selection.
				// Exercise TCP, DNS, and UDP (when enabled) separately before
				// advertising readiness so degraded states are never masked.
				probeCtx, cancel := context.WithDeadline(ctx, deadline)
				health = probeRelayHealth(probeCtx, c, health, true)
				if ctx.Err() != nil {
					cancel()
					return nil
				}
				select {
				case <-exited:
					cancel()
					return formatSingBoxExitError(waitErr, string(logTail.data[:logTail.used]), logTail.truncated)
				default:
				}
				cancel()
				if ctx.Err() != nil {
					return nil
				}
				select {
				case <-exited:
					return formatSingBoxExitError(waitErr, string(logTail.data[:logTail.used]), logTail.truncated)
				default:
				}
			}
			notifyReady(strings.Join(warnings, " "), health)
			ready = true
			ticker.Stop()
			tickC = nil
		}
	}
}

// os/exec serializes writes when Stdout and Stderr share the same writer.
// Read the buffer only after Wait has joined its pipe-copy goroutines.
type runtimeLogTail struct {
	data      [4096]byte
	used      int
	truncated bool
}

func (tail *runtimeLogTail) Write(p []byte) (int, error) {
	n := len(p)
	free := len(tail.data) - tail.used
	if n > free {
		tail.truncated = true
		if n >= len(tail.data) {
			p = p[n-len(tail.data):]
			tail.used = 0
		} else {
			tail.used = copy(tail.data[:], tail.data[n-free:tail.used])
		}
	}
	tail.used += copy(tail.data[tail.used:], p)
	return n, nil
}

func processExitCode(err error) (int, bool) {
	if err == nil {
		return 0, true
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), true
	}
	return 0, false
}

func formatExitCode(code int) string {
	if uint32(code) >= 0xC0000000 {
		return fmt.Sprintf("0x%08X", uint32(code))
	}
	return fmt.Sprintf("%d", code)
}

func isVerboseSingBoxLine(line string) bool {
	for _, prefix := range []string{"ERROR[", "FATAL[", "PANIC["} {
		if strings.HasPrefix(line, prefix) {
			return false
		}
	}
	for _, prefix := range []string{"TRACE[", "DEBUG[", "INFO[", "WARN["} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	fields := strings.Fields(line)
	for i := 0; i < len(fields) && i <= 3; i++ {
		switch fields[i] {
		case "TRACE", "DEBUG", "INFO", "WARN":
			return true
		case "ERROR", "FATAL", "PANIC":
			return false
		}
	}
	return false
}

func sanitizeErrorDetail(s string) string {
	s = secretURLPattern.ReplaceAllString(s, "$1://<redacted>@")
	s = dohTokenPattern.ReplaceAllString(s, "/<redacted>/dns-query")
	s = invitePattern.ReplaceAllString(s, "netbridge://<redacted>")
	s = passwordPattern.ReplaceAllString(s, "$1:<redacted>")
	s = jsonPassPattern.ReplaceAllString(s, `"password":"<redacted>"`)
	s = queryPassPattern.ReplaceAllString(s, "password=<redacted>")
	return s
}

func extractSingBoxErrorDetail(logTail string, truncated bool) string {
	const maxRunes = 1200
	logTail = strings.ReplaceAll(logTail, "\r\n", "\n")
	if truncated {
		if idx := strings.IndexByte(logTail, '\n'); idx >= 0 {
			logTail = logTail[idx+1:]
		} else {
			return ""
		}
	}
	lines := strings.Split(logTail, "\n")
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "panic:") || strings.HasPrefix(trimmed, "fatal error:") {
			return trimTailRunes(sanitizeErrorDetail(strings.TrimSpace(strings.Join(lines[i:], "\n"))), maxRunes)
		}
	}
	var kept []string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || isVerboseSingBoxLine(line) {
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		return ""
	}
	return trimTailRunes(sanitizeErrorDetail(strings.Join(kept, "\n")), maxRunes)
}

func trimTailRunes(s string, limit int) string {
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	return "…" + strings.TrimSpace(string(runes[len(runes)-limit+1:]))
}

func formatSingBoxExitError(waitErr error, logTail string, truncated bool) error {
	exitCode, hasCode := processExitCode(waitErr)
	detail := extractSingBoxErrorDetail(logTail, truncated)
	if detail != "" {
		if hasCode {
			return fmt.Errorf("sing-box завершился (код %s): %s", formatExitCode(exitCode), detail)
		}
		return fmt.Errorf("sing-box завершился: %s", detail)
	}
	if hasCode && uint32(exitCode) >= 0xC0000000 {
		return fmt.Errorf("sing-box аварийно завершился (код %s). В журнале нет ошибок — возможен системный сбой процесса", formatExitCode(exitCode))
	}
	if hasCode {
		return fmt.Errorf("sing-box неожиданно завершился (код %s). В журнале нет ошибок — процесс мог быть остановлен сторонней программой (например, другим VPN-клиентом или антивирусом)", formatExitCode(exitCode))
	}
	return errors.New("sing-box неожиданно завершился без записи ошибки в журнал — процесс мог быть остановлен сторонней программой")
}

func localProxyReady(port int) bool {
	conn, err := net.DialTimeout("tcp4", loopback(port), 200*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// flushWindowsDNS clears the Windows DNS Client resolver cache in-process via
// dnsapi.dll!DnsFlushResolverCache, avoiding slow ipconfig.exe subprocess spawns.
func flushWindowsDNS() {
	if procDnsFlushResolverCache.Find() == nil {
		if ok, _, _ := procDnsFlushResolverCache.Call(); ok != 0 {
			return
		}
	}
	if system, err := windows.GetSystemDirectory(); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, filepath.Join(system, "ipconfig.exe"), "/flushdns")
		cmd.Dir = system
		if env, envErr := sanitizedSystemEnv(); envErr == nil {
			cmd.Env = env
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		if job, startErr := startManagedProcess(cmd, true); startErr == nil {
			_ = cmd.Wait()
			windows.CloseHandle(job)
		}
	}
}

func tunnelInterfaceReady() bool {
	iface, err := net.InterfaceByName(tunnelName)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if strings.HasPrefix(addr.String(), tunnelAddress+"/") {
			return true
		}
	}
	return false
}

// A global address by itself may belong to a disconnected or host-only
// network. Verify both an active non-TUN adapter with a link-local/global
// IPv6 gateway AND a live kernel IPv6 default route (zero packets sent).
func physicalIPv6Available() bool {
	hasAdapterV6 := false
	size := uint32(15 << 10)
	for attempts := 0; attempts < 3 && size > 0 && size <= 16<<20; attempts++ {
		b := make([]byte, size)
		head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&b[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET6, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, head, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return false
		}
		for a := head; a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || windows.UTF16PtrToString(a.FriendlyName) == tunnelName {
				continue
			}
			gateway := false
			for g := a.FirstGatewayAddress; g != nil; g = g.Next {
				if g.Address.Sockaddr == nil {
					continue
				}
				addr, _ := g.Address.Sockaddr.Sockaddr()
				if v, ok := addr.(*syscall.SockaddrInet6); ok && v.Addr != [16]byte{} {
					gateway = true
					break
				}
			}
			if !gateway {
				continue
			}
			for u := a.FirstUnicastAddress; u != nil; u = u.Next {
				if u.Address.Sockaddr == nil {
					continue
				}
				addr, _ := u.Address.Sockaddr.Sockaddr()
				if v, ok := addr.(*syscall.SockaddrInet6); ok && isPublicUnicastIP(netip.AddrFrom16(v.Addr)) {
					hasAdapterV6 = true
					break
				}
			}
			if hasAdapterV6 {
				break
			}
		}
		break
	}
	if !hasAdapterV6 {
		return false
	}
	// Confirm the Windows IPv6 routing table actually selects a public physical
	// source address for an external IPv6 target (UDP Dial does not send packets).
	conn, err := net.Dial("udp6", "[2606:4700:4700::1111]:443")
	if err != nil {
		return false
	}
	defer conn.Close()
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		if ip, ok := netip.AddrFromSlice(la.IP); ok {
			ip = ip.Unmap()
			return ip.Is6() && isPublicUnicastIP(ip) && ip.String() != tunnelAddressIPv6
		}
	}
	return false
}

// Only compare addresses assigned to active interfaces. Routing-table
// conflicts require a separate check on the host.
func localRangeConflict() bool {
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Name == tunnelName || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			p, err := netip.ParsePrefix(addr.String())
			if err != nil || p.Bits() == 0 {
				continue
			}
			for _, r := range []string{fakeIPv4, fakeIPv6, tunnelAddress + "/30", tunnelAddressIPv6 + "/126"} {
				if p.Overlaps(netip.MustParsePrefix(r)) {
					return true
				}
			}
		}
	}
	return false
}

func stopTunProcess(cmd *exec.Cmd, job windows.Handle, exited <-chan struct{}) error {
	select {
	case <-exited:
		return nil
	default:
	}
	// Detach any inherited console first so AttachConsole succeeds cleanly, and
	// keep Ctrl-C ignored until the child exits or the grace window expires so
	// asynchronous CTRL_C_EVENT delivery cannot terminate the worker itself.
	_, _, _ = procFreeConsole.Call()
	attached, _, _ := procAttachConsole.Call(uintptr(cmd.Process.Pid))
	if attached != 0 {
		_, _, _ = procSetConsoleCtrlHandler.Call(0, 1)
		err := windows.GenerateConsoleCtrlEvent(0, 0)
		if err == nil {
			select {
			case <-exited:
				_, _, _ = procFreeConsole.Call()
				_, _, _ = procSetConsoleCtrlHandler.Call(0, 0)
				return nil
			case <-time.After(5 * time.Second):
			}
		}
		_, _, _ = procFreeConsole.Call()
		_, _, _ = procSetConsoleCtrlHandler.Call(0, 0)
	}
	if err := windows.TerminateJobObject(job, 1); err != nil {
		if killErr := cmd.Process.Kill(); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
			return fmt.Errorf("не удалось остановить sing-box: %w", errors.Join(err, killErr))
		}
	}
	select {
	case <-exited:
		return nil
	case <-time.After(3 * time.Second):
		return errors.New("sing-box не завершился после остановки")
	}
}

// Match only the fixed diagnostic hosts, using the same domain semantics as
// the generated rule sets. Full VPS DNS entries without "*." are exact.
func diagnosticTargets(c config) (direct, routed string) {
	proxy, _ := domainRules(c.ProxyDomains)
	exact, suffix, _ := parseDomainRules(c.DNSDomains)
	if c.AccessID != "" || c.Access != nil {
		suffix = append(suffix, exact...)
		exact = nil
	}
	selected := func(host string) bool {
		return matchesDomain(host, proxy) || matchesDomain(host, suffix) || slices.Contains(exact, host)
	}
	for _, host := range []string{"example.com", "example.net", "www.iana.org"} {
		if !selected(host) {
			direct = host
			break
		}
	}
	for _, host := range []string{"www.youtube.com", "chatgpt.com", "example.com", "example.net", "www.iana.org"} {
		if selected(host) {
			routed = host
			break
		}
	}
	return direct, routed
}

func diagnosticAnswersMatch(addresses []net.IP, fakeNet *net.IPNet, routed bool) bool {
	for _, address := range addresses {
		if address.To4() == nil || fakeNet.Contains(address) != routed {
			return false
		}
	}
	return len(addresses) > 0
}

func probeRelayHealth(ctx context.Context, c config, h connectionHealth, full bool) connectionHealth {
	if verifyProxy(ctx, c) != nil {
		h.TCP, h.VPS = healthDegraded, healthDegraded
	} else {
		h.TCP, h.VPS = healthOK, healthOK
	}
	if full || h.DNS != healthOK {
		h.DNS = probeDNSHealth(ctx, c)
	}
	if !c.UDPEnabled {
		h.UDP = healthDisabled
	} else if full || h.UDP != healthOK {
		if verifyUDPRelay(ctx, c) != nil {
			h.UDP = healthDegraded
		} else {
			h.UDP = healthOK
		}
	}
	return h
}

func probeDNSHealth(ctx context.Context, c config) string {
	dnsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, fakeNet, _ := net.ParseCIDR(fakeIPv4)
	directHost, target := diagnosticTargets(c)
	if target != "" {
		addrs, err := net.DefaultResolver.LookupIP(dnsCtx, "ip4", target)
		if err != nil || !diagnosticAnswersMatch(addrs, fakeNet, true) {
			return healthDegraded
		}
	}
	if directHost != "" {
		addrs, err := net.DefaultResolver.LookupIP(dnsCtx, "ip4", directHost)
		if err != nil || !diagnosticAnswersMatch(addrs, fakeNet, false) {
			return healthDegraded
		}
	}
	if target == "" && directHost == "" {
		return healthUnknown
	}
	return healthOK
}

func checkGlobal(ctx context.Context, c config) (string, string) {
	msg, kind, _ := checkGlobalDetailed(ctx, c)
	return msg, kind
}

func checkGlobalDetailed(ctx context.Context, c config) (string, string, connectionHealth) {
	health := connectionHealth{
		Adapter: healthError,
		DNS:     healthUnknown,
		TCP:     healthUnknown,
		UDP:     healthDisabled,
		VPS:     healthUnknown,
	}
	if c.UDPEnabled {
		health.UDP = healthUnknown
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if !tunnelInterfaceReady() {
		return "Ошибка: адаптер NetBridge недоступен", msgKindError, health
	}
	health.Adapter = healthOK
	_, fakeNet, _ := net.ParseCIDR(fakeIPv4)
	directHost, target := diagnosticTargets(c)
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	if directHost != "" {
		addresses, err := net.DefaultResolver.LookupIP(ctx, "ip4", directHost)
		if err != nil {
			health.DNS = healthError
			return "Ошибка DNS обычных сайтов: " + err.Error(), msgKindError, health
		}
		if !diagnosticAnswersMatch(addresses, fakeNet, false) {
			health.DNS = healthError
			return "Ошибка DNS обычных сайтов: не получены прямые адреса", msgKindError, health
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+directHost+"/", nil)
		resp, err := client.Do(req)
		if err != nil {
			health.DNS = healthOK
			return "DNS обычных сайтов работает. Ошибка прямого HTTPS: " + err.Error(), msgKindError, health
		}
		resp.Body.Close()
		if resp.StatusCode >= 400 {
			health.DNS = healthOK
			return fmt.Sprintf("Ошибка прямого HTTPS: %s вернул HTTP %d", directHost, resp.StatusCode), msgKindError, health
		}
	}
	if err := verifyProxy(ctx, c); err != nil {
		health.TCP = healthError
		health.VPS = healthError
		return "Ошибка доступа к VPS (TCP): " + err.Error(), msgKindError, health
	}
	health.TCP = healthOK
	health.VPS = healthOK
	if c.UDPEnabled {
		if udpErr := verifyUDPRelay(ctx, c); udpErr != nil {
			health.UDP = healthDegraded
		} else {
			health.UDP = healthOK
		}
	}
	if target == "" {
		health.DNS = healthOK
		if health.UDP == healthDegraded {
			return "TCP через VPS и прямой HTTPS работают, но UDP-реле не ответило", msgKindWarning, health
		}
		return "Системный DNS и прямой HTTPS доступны. Среди проверочных адресов нет домена для проверки TUN", msgKindWarning, health
	}
	targetURL := "https://" + target + "/"
	if target == "www.youtube.com" {
		targetURL = "https://www.youtube.com/generate_204"
	}
	addresses, err := net.DefaultResolver.LookupIP(ctx, "ip4", target)
	if err != nil {
		health.DNS = healthError
		return "Ошибка системного DNS: " + err.Error(), msgKindError, health
	}
	// All selected domains (both Proxy and DNS in both Self-Hosted and Full VPS) use FakeIP.
	if !diagnosticAnswersMatch(addresses, fakeNet, true) {
		health.DNS = healthError
		return "Ошибка: Windows использует другой DNS или старый DNS-кэш", msgKindError, health
	}
	health.DNS = healthOK
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	resp, err := client.Do(req)
	if err != nil {
		health.TCP = healthDegraded
		return "Ошибка HTTPS через TUN: " + err.Error(), msgKindError, health
	}
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Sprintf("Системный DNS работает. %s вернул HTTP %d", target, resp.StatusCode), msgKindWarning, health
	}
	if health.UDP == healthDegraded {
		return "DNS и TCP через VPS работают, но UDP-реле не подтверждено", msgKindWarning, health
	}
	if directHost == "" {
		return "HTTPS через TUN доступен. Все проверочные адреса направлены через TUN, прямое соединение не проверено", msgKindWarning, health
	}
	if c.UDPEnabled {
		return "DNS, TCP и UDP через VPS работают", msgKindSuccess, health
	}
	return "Системный DNS и HTTPS через TUN работают", msgKindSuccess, health
}

const fakeIPGenerations = 8

// Advance only when launching the real worker. Eight disjoint in-memory /18
// IPv4 (16k entries max) and /116 IPv6 (4k entries max) generations bound
// memory growth and avoid reusing recently cached answers across reconnects.
// Keep a single non-sensitive byte, never the domain-to-address mapping.
func (c *config) nextFakePool(stateDir string, admin bool) error {
	path := filepath.Join(stateDir, "fakeip.generation")
	raw, err := readAdminRegularFileSafe(path, 1, admin)
	next := byte(1)
	if err == nil {
		if len(raw) != 1 || raw[0] >= fakeIPGenerations {
			return errors.New("повреждён счётчик диапазонов FakeIP")
		}
		next = (raw[0] + 1) % fakeIPGenerations
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeFileAtomicSafe(path, []byte{next}, admin); err != nil {
		return err
	}
	c.fakePool4 = fmt.Sprintf("198.%d.%d.0/18", 18+next/4, 64*(next%4))
	c.fakePool6 = fmt.Sprintf("2001:2:0:%x::/116", next)
	return nil
}
