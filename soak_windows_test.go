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
	"crypto/sha1" // RFC 6455 handshake, not a signature.
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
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
		c.LockLocalProxy = true
		c.localSecret = newAccessID()
		checkUDPRelay(t, c, dir, c.Access.Server.Server)
	} else {
		t.Log("UDP disabled in current profile")
	}
}

func dialSOCKS5(ctx context.Context, proxyAddr, host string, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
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
	default:
		err = fmt.Errorf("invalid SOCKS5 address type")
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
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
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

	defer h1Client.CloseIdleConnections()
	defer h2Client.CloseIdleConnections()

	// 1. Egress IP confirmation through Hysteria 2 TCP (must equal VPS IP, never printed).
	resp, err := h2Client.Get("https://api.ipify.org/")
	if err != nil {
		t.Fatalf("ipify through relay failed: %v", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
	resp.Body.Close()
	if readErr != nil || resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 || strings.TrimSpace(string(body)) != c.Access.Server.Server {
		t.Fatalf("relay TCP egress did not match VPS IP (proto=%s status=%d)", resp.Proto, resp.StatusCode)
	}
	t.Logf("TCP egress verified == VPS IP (proto=%s)", resp.Proto)

	// 2. HTTP/1.1 explicit verification.
	r1, err := h1Client.Get("https://www.iana.org/")
	if err != nil {
		t.Fatalf("HTTP/1.1 check failed: %v", err)
	}
	_, readErr = io.Copy(io.Discard, io.LimitReader(r1.Body, 32<<10))
	r1.Body.Close()
	if readErr != nil || r1.ProtoMajor != 1 || r1.ProtoMinor != 1 || r1.StatusCode != http.StatusOK {
		t.Fatalf("HTTP/1.1 check failed: status=%d proto=%s read=%v", r1.StatusCode, r1.Proto, readErr)
	}
	t.Logf("HTTP/1.1 verified: proto=%s status=%d", r1.Proto, r1.StatusCode)

	// 3. Connection failures do not identify which rule (if any) blocked
	// traffic. Check generated policy offline in TestGeneratedRelayACL and
	// deployed policy with install.py check_policy at provisioning time.

	// 4. Real target services. Log negotiated protocols per service.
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
		n, readErr := io.Copy(io.Discard, io.LimitReader(r.Body, 32<<10))
		r.Body.Close()
		want := http.StatusOK
		if svc.name == "YouTube" {
			want = http.StatusNoContent
		}
		if readErr != nil || r.StatusCode != want || (want == http.StatusOK && n == 0) {
			t.Errorf("Service %s: expected HTTP %d, received %d, bytes=%d read=%v", svc.name, want, r.StatusCode, n, readErr)
		}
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
	upgrade, err := http.ReadResponse(bufio.NewReader(io.LimitReader(tlsWS, 16<<10)), nil)
	tlsWS.Close()
	if err != nil {
		t.Fatal("Discord Gateway invalid upgrade response")
	}
	upgrade.Body.Close()
	accept := sha1.Sum([]byte(base64.StdEncoding.EncodeToString(keyBytes[:]) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if upgrade.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(upgrade.Header.Get("Upgrade"), "websocket") ||
		!strings.EqualFold(upgrade.Header.Get("Connection"), "Upgrade") ||
		upgrade.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(accept[:]) {
		t.Fatalf("Discord Gateway WSS upgrade failed: HTTP %d", upgrade.StatusCode)
	}
	t.Logf("Discord Gateway WSS handshake verified (%dms)", time.Since(wsStart).Milliseconds())

	// 6. UDP STUN latency & jitter (5 samples through live SOCKS5 UDP Associate).
	control, err := net.DialTimeout("tcp4", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(15 * time.Second))
	_, _ = control.Write([]byte{5, 1, 0})
	method := make([]byte, 2)
	if _, err := io.ReadFull(control, method); err != nil || !bytes.Equal(method, []byte{5, 0}) {
		t.Fatal("SOCKS negotiation failed")
	}
	_, _ = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	assoc := make([]byte, 10)
	if _, err := io.ReadFull(control, assoc); err != nil || !bytes.Equal(assoc[:4], []byte{5, 0, 0, 1}) {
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
		if err != nil {
			t.Fatalf("STUN sample %d read failed: %v", i, err)
		}
		assertSTUNEgress(t, buf[:n], tx, c.Access.Server.Server)
		udpRtts = append(udpRtts, float64(time.Since(t0).Microseconds())/1000.0)
	}
	var jitterSum float64
	for i := 1; i < len(udpRtts); i++ {
		jitterSum += math.Abs(udpRtts[i] - udpRtts[i-1])
	}
	slices.Sort(udpRtts)
	t.Logf("UDP STUN (5 samples): min=%.1fms p50=%.1fms max=%.1fms jitter=%.1fms loss=0%%",
		udpRtts[0], udpRtts[len(udpRtts)/2], udpRtts[len(udpRtts)-1], jitterSum/float64(len(udpRtts)-1))

	// 7. 24 concurrent HTTPS requests (HTTP/2 may multiplex) + 2 MB throughput download test.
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
			_, readErr := io.Copy(io.Discard, io.LimitReader(r.Body, 1))
			r.Body.Close()
			if readErr == nil && r.StatusCode == 204 {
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
	if err != nil {
		t.Errorf("throughput test failed: %v", err)
	} else {
		dlBytes, readErr := io.Copy(io.Discard, io.LimitReader(dlResp.Body, 2_000_001))
		dlResp.Body.Close()
		if readErr != nil || dlResp.StatusCode != http.StatusOK || dlBytes != 2_000_000 {
			t.Errorf("throughput test invalid: status=%d bytes=%d read=%v", dlResp.StatusCode, dlBytes, readErr)
		} else {
			dlSec := time.Since(dlStart).Seconds()
			t.Logf("Throughput test: %d bytes in %.2fs = %.2f Mbps", dlBytes, dlSec, (float64(dlBytes)*8/1e6)/dlSec)
		}
	}

	// 8. Bracket negative probes with successful positive controls. Their
	// generic errors cannot prove which stage rejected the connection.
	if err := probeSelfHost(t.Context(), c, tools); err != nil {
		t.Fatal("pre-chaos positive control failed")
	}
	badKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(999),
		IPAddresses:  []net.IP{net.ParseIP(c.Access.Server.Server)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	badDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &badKey.PublicKey, badKey)
	if err != nil {
		t.Fatal(err)
	}
	badCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: badDER}))

	// 8a. Invalid TLS certificate pin must be rejected!
	cBadCert := c
	accBadCert := *c.Access
	accBadCert.Server.Certificate = badCertPEM
	cBadCert.Access = &accBadCert
	expectFailure := func(t *testing.T, label string, bad config) {
		t.Helper()
		probeCtx, cancelProbe := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancelProbe()
		if err := probeSelfHost(probeCtx, bad, tools); err == nil {
			t.Errorf("%s unexpectedly connected", label)
		} else if probeCtx.Err() != nil {
			t.Errorf("%s timed out or cancelled; result inconclusive", label)
		} else {
			t.Logf("%s failed to connect within the time budget", label)
		}
		if err := probeSelfHost(t.Context(), c, tools); err != nil {
			t.Fatalf("positive control after %s failed", label)
		}
	}
	expectFailure(t, "invalid TLS pin", cBadCert)

	// 8b. Use one invalid credential only for the opted-in managed relay.
	t.Run("invalid-credential", func(t *testing.T) {
		cBadPass := c
		accBadPass := *c.Access
		accBadPass.Server.Password = "owner:intentionally-wrong-password-1234567890"
		cBadPass.Access = &accBadPass
		expectFailure(t, "invalid password", cBadPass)
	})

	// 8c. Use a cancelled context instead of assuming some other port on the
	// live VPS is unused. This exercises cancellation, not firewall policy.
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	started := time.Now()
	if err := probeSelfHost(cancelled, c, tools); err == nil || time.Since(started) > 5*time.Second {
		t.Error("cancelled probe did not fail promptly")
	}
}

// Check installer-generated policies without sending test traffic to private
// addresses or third-party SMTP ports. This does not inspect a live server.
func TestGeneratedRelayACL(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python", "-I", "-B", "-c",
		"import json, runpy; make = runpy.run_path('server/selfhost/install.py')['make_config']; print(json.dumps(make('192.0.2.3',443,(),{})['acl']['rules']))")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("generate relay ACL with Python: %v", err)
	}
	var rules []struct{ Outbound, Match string }
	if err = json.Unmarshal(out, &rules); err != nil {
		t.Fatal(err)
	}
	if len(rules) != 6 || rules[0].Outbound != "public-v4" || rules[0].Match != `proto == "tcp" && dst.host == "127.0.0.1" && dst.port == 28054` ||
		rules[1].Outbound != "reject" || rules[1].Match != "dst.port == 53" ||
		rules[2].Outbound != "reject" || rules[2].Match != `proto == "tcp" && (dst.port == 25 || dst.port == 465 || dst.port == 587)` ||
		rules[3].Outbound != "reject" || rules[4].Outbound != "public-v4" || rules[4].Match != `dst.ipv4 != ""` ||
		rules[5].Outbound != "reject" || rules[5].Match != "true" {
		t.Fatal("unexpected ACL precedence or action")
	}
	for _, cidr := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "192.0.2.3/32", "::1/128"} {
		if !slices.Contains(strings.Split(rules[3].Match, " || "), `cidr("`+cidr+`")`) {
			t.Errorf("missing reserved/local ACL for %s", cidr)
		}
	}
}
