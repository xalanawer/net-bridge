// SPDX-License-Identifier: GPL-3.0-or-later

//go:build netbridge_integration

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// This opt-in test never exports the saved credential or changes system routing.
func TestManagedRelayLive(t *testing.T) {
	if os.Getenv("NETBRIDGE_LIVE_MANAGED") != "1" {
		t.Skip("requires explicit access to the active self-hosted profile")
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(cache, "NetBridge")
	c, err := loadConfig(filepath.Join(work, "client.json"))
	if err != nil || c.AccessID == "" {
		t.Fatal("no active managed profile")
	}
	saved, err := loadStoredAccess(work, c.AccessID)
	if err != nil {
		t.Fatal("cannot read the saved profile")
	}
	c.Access = &saved.Connection
	tools := filepath.Join(work, "tools")
	dir := t.TempDir()
	if err := stageVerifiedBinariesWithACL(tools, dir, []verifiedBinary{
		{name: singBox.file, digest: singBoxDigest},
		{name: singBox.sidecar, digest: cronetDigest},
		{name: wintun.file, digest: wintunDigest},
	}, false); err != nil {
		t.Fatal(err)
	}
	for _, v6 := range []bool{false, true} {
		raw, err := c.tunnelConfig(0, v6)
		if err != nil {
			t.Fatal("invalid tunnel config")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		cmd := exec.CommandContext(ctx, filepath.Join(dir, singBox.file), "check", "-c", "stdin")
		cmd.Dir = dir
		cmd.Stdin = bytes.NewReader(raw)
		err = cmd.Run()
		cancel()
		clear(raw)
		if err != nil {
			t.Fatalf("config check v6=%t: %v", v6, err)
		}
	}
	start := time.Now()
	if err := probeSelfHost(t.Context(), c, tools); err != nil {
		t.Fatal("relay DNS/HTTPS check failed")
	}
	fmt.Printf("relay_ms=%d goroutines=%d\n", time.Since(start).Milliseconds(), runtime.NumGoroutine())
	if c.UDPEnabled {
		checkUDPRelay(t, c, dir, c.Access.Server.Server)
	} else {
		t.Log("UDP disabled in current profile")
	}
}

func dialSOCKS5(ctx context.Context, proxyAddr, host string, port uint16) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp4", proxyAddr)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		conn.Close()
		return nil, err
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil || method[0] != 5 || method[1] != 0 {
		conn.Close()
		return nil, fmt.Errorf("socks5 auth failed: %v %x", err, method)
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 5, 1, 0, 3, byte(len(host)))
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 5 || hdr[1] != 0 {
		conn.Close()
		return nil, fmt.Errorf("socks5 connect failed: err=%v rep=%x", err, hdr)
	}
	switch hdr[3] {
	case 1:
		_, err = io.ReadFull(conn, make([]byte, 6))
	case 3:
		lb := make([]byte, 1)
		if _, err = io.ReadFull(conn, lb); err == nil {
			_, err = io.ReadFull(conn, make([]byte, int(lb[0])+2))
		}
	case 4:
		_, err = io.ReadFull(conn, make([]byte, 18))
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func TestManagedServicesAndChaosLive(t *testing.T) {
	if os.Getenv("NETBRIDGE_LIVE_MANAGED") != "1" {
		t.Skip("requires explicit access to the active self-hosted profile")
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(cache, "NetBridge")
	c, err := loadConfig(filepath.Join(work, "client.json"))
	if err != nil || c.AccessID == "" {
		t.Fatal("no active managed profile")
	}
	saved, err := loadStoredAccess(work, c.AccessID)
	if err != nil {
		t.Fatal("cannot read the saved profile")
	}
	c.Access = &saved.Connection
	c.UDPEnabled = true
	tools := filepath.Join(work, "tools")
	dir := t.TempDir()
	if err := stageVerifiedBinariesWithACL(tools, dir, []verifiedBinary{
		{name: singBox.file, digest: singBoxDigest},
		{name: singBox.sidecar, digest: cronetDigest},
		{name: wintun.file, digest: wintunDigest},
	}, false); err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()

	settings, err := c.tunnelConfig(port, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, singBox.file), "run", "-c", "stdin", "--disable-color")
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(settings)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exits := make(chan error, 1)
	go func() { exits <- cmd.Wait(); close(exits) }()
	defer func() { cancel(); <-exits }()
	if err := waitPort(ctx, port, exits); err != nil {
		t.Fatal(err)
	}

	proxyAddr := loopback(port)
	dialViaRelay := func(dctx context.Context, _, addr string) (net.Conn, error) {
		h, pStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		pNum, err := net.LookupPort("tcp", pStr)
		if err != nil {
			return nil, err
		}
		return dialSOCKS5(dctx, proxyAddr, h, uint16(pNum))
	}
	h2Client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			DialContext:       dialViaRelay,
			ForceAttemptHTTP2: true,
		},
	}
	h1Client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			DialContext:       dialViaRelay,
			ForceAttemptHTTP2: false,
			TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
	}

	// 1. Egress IP confirmation through Hysteria 2 TCP (must equal VPS IP, never printed).
	resp, err := h2Client.Get("https://api.ipify.org/")
	if err != nil {
		t.Fatalf("ipify through relay failed: %v", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
	resp.Body.Close()
	if strings.TrimSpace(string(body)) != c.Access.Server.Server {
		t.Fatalf("relay TCP egress did not match VPS IP (proto=%s status=%d)", resp.Proto, resp.StatusCode)
	}
	t.Logf("TCP egress verified == VPS IP (proto=%s)", resp.Proto)

	// 2. HTTP/1.1 explicit verification.
	r1, err := h1Client.Get("https://www.iana.org/")
	if err != nil || r1.ProtoMajor != 1 || r1.StatusCode != 200 {
		t.Fatalf("HTTP/1.1 check failed: err=%v resp=%v", err, r1)
	}
	_, _ = io.Copy(io.Discard, r1.Body)
	r1.Body.Close()
	t.Logf("HTTP/1.1 verified: proto=%s status=%d", r1.Proto, r1.StatusCode)

	// 3. Server ACL SSRF & SMTP rejection verification through live relay.
	// Note: Hysteria 2 TCP streams use optimistic 0-RTT open, so sing-box's
	// SOCKS5 inbound sends REP=0 before the server returns TCPResponse(reject);
	// verify that reading from the stream fails immediately with 0 bytes (no banner/data).
	for _, blocked := range []struct {
		name string
		host string
		port uint16
	}{
		{"RFC1918 private", "10.0.0.1", 443},
		{"VPS loopback SSH", "127.0.0.1", 22},
		{"Public SMTP 25", "1.1.1.1", 25},
		{"Public SMTP 587", "1.1.1.1", 587},
	} {
		bctx, bcancel := context.WithTimeout(ctx, 4*time.Second)
		conn, berr := dialSOCKS5(bctx, proxyAddr, blocked.host, blocked.port)
		bcancel()
		if berr == nil {
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\n\r\n"))
			buf := make([]byte, 64)
			n, rerr := conn.Read(buf)
			conn.Close()
			if n > 0 {
				t.Fatalf("SECURITY FAILURE: server ACL allowed %s (%s:%d), received %d bytes (%q)", blocked.name, blocked.host, blocked.port, n, string(buf[:n]))
			}
			berr = rerr
		}
		t.Logf("Server ACL blocked %s: %v", blocked.name, berr)
	}

	// 4. Real target services via live VPS relay (HTTP/2).
	for _, svc := range []struct {
		name string
		url  string
	}{
		{"Discord API", "https://discord.com/api/v10/gateway"},
		{"YouTube", "https://www.youtube.com/generate_204"},
		{"Telegram", "https://telegram.org/"},
		{"Telegram API", "https://api.telegram.org/"},
		{"Roblox", "https://www.roblox.com/"},
		{"ChatGPT", "https://chatgpt.com/"},
		{"Claude", "https://claude.ai/"},
		{"Gemini", "https://gemini.google.com/"},
		{"GitHub", "https://api.github.com/zen"},
		{"Spotify", "https://open.spotify.com/"},
		{"IANA", "https://www.iana.org/"},
	} {
		t0 := time.Now()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, svc.url, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetBridgeAudit/1.0")
		r, err := h2Client.Do(req)
		if err != nil {
			t.Errorf("Service %s failed: %v", svc.name, err)
			continue
		}
		n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 32<<10))
		r.Body.Close()
		t.Logf("Service %-14s: status=%d proto=%s bytes=%d elapsed=%dms", svc.name, r.StatusCode, r.Proto, n, time.Since(t0).Milliseconds())
	}

	// 5. WebSocket (wss://gateway.discord.gg/?v=10&encoding=json) through live VPS relay.
	wsCtx, wsCancel := context.WithTimeout(ctx, 10*time.Second)
	rawWS, err := dialSOCKS5(wsCtx, proxyAddr, "gateway.discord.gg", 443)
	wsCancel()
	if err != nil {
		t.Fatalf("Discord Gateway dial failed: %v", err)
	}
	tlsWS := tls.Client(rawWS, &tls.Config{ServerName: "gateway.discord.gg", MinVersion: tls.VersionTLS12})
	_ = tlsWS.SetDeadline(time.Now().Add(8 * time.Second))
	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsStart := time.Now()
	wsReq := "GET /?v=10&encoding=json HTTP/1.1\r\nHost: gateway.discord.gg\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " +
		base64.StdEncoding.EncodeToString(keyBytes[:]) + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(tlsWS, wsReq); err != nil {
		tlsWS.Close()
		t.Fatalf("Discord Gateway WSS write failed: %v", err)
	}
	statusLine, err := bufio.NewReader(tlsWS).ReadString('\n')
	tlsWS.Close()
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("Discord Gateway WSS upgrade failed: %q err=%v", strings.TrimSpace(statusLine), err)
	}
	t.Logf("Discord Gateway WSS verified: %s (%dms)", strings.TrimSpace(statusLine), time.Since(wsStart).Milliseconds())

	// 6. UDP STUN latency & jitter (5 samples through live SOCKS5 UDP Associate).
	control, err := net.DialTimeout("tcp4", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(15 * time.Second))
	_, _ = control.Write([]byte{5, 1, 0})
	_, _ = io.ReadFull(control, make([]byte, 2))
	_, _ = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	assoc := make([]byte, 10)
	if _, err := io.ReadFull(control, assoc); err != nil || assoc[1] != 0 {
		t.Fatalf("SOCKS5 UDP associate failed: %v", err)
	}
	udpRelay := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(assoc[8:]))}
	udpConn, err := net.DialUDP("udp4", nil, udpRelay)
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	var udpRtts []float64
	for i := range 5 {
		const host = "stun.cloudflare.com"
		var tx [12]byte
		_, _ = rand.Read(tx[:])
		q := append([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, tx[:]...)
		pkt := append([]byte{0, 0, 0, 3, byte(len(host))}, host...)
		pkt = binary.BigEndian.AppendUint16(pkt, 3478)
		_ = udpConn.SetDeadline(time.Now().Add(4 * time.Second))
		t0 := time.Now()
		if _, err := udpConn.Write(append(pkt, q...)); err != nil {
			t.Fatalf("STUN sample %d write failed: %v", i, err)
		}
		buf := make([]byte, 1024)
		n, err := udpConn.Read(buf)
		if err != nil || !bytes.Contains(buf[:n], tx[:]) {
			t.Fatalf("STUN sample %d read failed: %v", i, err)
		}
		udpRtts = append(udpRtts, float64(time.Since(t0).Microseconds())/1000.0)
	}
	var jitterSum float64
	for i := 1; i < len(udpRtts); i++ {
		jitterSum += math.Abs(udpRtts[i] - udpRtts[i-1])
	}
	slices.Sort(udpRtts)
	t.Logf("UDP STUN (5 samples): min=%.1fms p50=%.1fms max=%.1fms jitter=%.1fms loss=0%%",
		udpRtts[0], udpRtts[len(udpRtts)/2], udpRtts[len(udpRtts)-1], jitterSum/float64(len(udpRtts)-1))

	// 7. 24-connection concurrent HTTPS stress test + 2 MB throughput download test.
	const workers = 24
	var wg sync.WaitGroup
	var okCount atomic.Int32
	latCh := make(chan int64, workers)
	stressStart := time.Now()
	for range workers {
		wg.Go(func() {
			t0 := time.Now()
			r, err := h2Client.Get("https://www.youtube.com/generate_204")
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, r.Body)
			r.Body.Close()
			if r.StatusCode == 204 {
				okCount.Add(1)
				latCh <- time.Since(t0).Milliseconds()
			}
		})
	}
	wg.Wait()
	close(latCh)
	var lats []int64
	for v := range latCh {
		lats = append(lats, v)
	}
	slices.Sort(lats)
	if okCount.Load() != workers {
		t.Fatalf("concurrent HTTPS stress: %d/%d succeeded", okCount.Load(), workers)
	}
	t.Logf("Concurrent HTTPS (%d parallel): 100%% OK in %dms (p50=%dms p95=%dms max=%dms)",
		workers, time.Since(stressStart).Milliseconds(), lats[len(lats)/2], lats[(len(lats)*95)/100], lats[len(lats)-1])

	dlStart := time.Now()
	dlResp, err := h2Client.Get("https://speed.cloudflare.com/__down?bytes=2000000")
	if err == nil && dlResp.StatusCode == 200 {
		dlBytes, _ := io.Copy(io.Discard, dlResp.Body)
		dlResp.Body.Close()
		dlSec := time.Since(dlStart).Seconds()
		t.Logf("Throughput test: %d bytes in %.2fs = %.2f Mbps", dlBytes, dlSec, (float64(dlBytes)*8/1e6)/dlSec)
	} else {
		if dlResp != nil {
			dlResp.Body.Close()
		}
		t.Logf("Throughput endpoint skipped/unavailable: err=%v", err)
	}

	// 8. Chaos & Security Rejection Tests (invalid TLS cert pin, wrong password, closed port).
	badKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(999),
		IPAddresses:  []net.IP{net.ParseIP(c.Access.Server.Server)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	badDER, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &badKey.PublicKey, badKey)
	badCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: badDER}))

	// 8a. Invalid TLS certificate pin must be rejected!
	cBadCert := c
	accBadCert := *c.Access
	accBadCert.Server.Certificate = badCertPEM
	cBadCert.Access = &accBadCert
	pCtx1, pCancel1 := context.WithTimeout(context.Background(), 12*time.Second)
	errBadCert := probeSelfHost(pCtx1, cBadCert, tools)
	pCancel1()
	if errBadCert == nil {
		t.Fatal("SECURITY FAILURE: probeSelfHost accepted mismatched TLS certificate pin!")
	}
	t.Logf("Chaos invalid TLS cert rejected cleanly: %v", errBadCert)

	// 8b. Wrong auth password must be rejected!
	cBadPass := c
	accBadPass := *c.Access
	accBadPass.Server.Password = "owner:intentionally-wrong-password-1234567890"
	cBadPass.Access = &accBadPass
	pCtx2, pCancel2 := context.WithTimeout(context.Background(), 12*time.Second)
	errBadPass := probeSelfHost(pCtx2, cBadPass, tools)
	pCancel2()
	if errBadPass == nil {
		t.Fatal("SECURITY FAILURE: probeSelfHost accepted wrong password!")
	}
	t.Logf("Chaos wrong password rejected cleanly: %v", errBadPass)

	// 8c. Unreachable UDP port (blocked by UFW) must time out cleanly without hanging.
	cBadPort := c
	accBadPort := *c.Access
	accBadPort.Server.Port = 59999
	cBadPort.Access = &accBadPort
	pCtx3, pCancel3 := context.WithTimeout(context.Background(), 10*time.Second)
	errBadPort := probeSelfHost(pCtx3, cBadPort, tools)
	pCancel3()
	if errBadPort == nil {
		t.Fatal("expected unreachable UDP/59999 port to fail")
	}
	t.Logf("Chaos unreachable/firewalled port failed cleanly: %v", errBadPort)
}
