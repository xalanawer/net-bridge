// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Windows reserves different ephemeral port ranges for TCP and UDP.
// Hold both sockets before starting either half of the DNS fixture.
func listenDNSPair(t *testing.T) (net.Listener, net.PacketConn) {
	t.Helper()
	var lastErr error
	for range 16 {
		packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp4", packet.LocalAddr().String())
		if err == nil {
			return listener, packet
		}
		packet.Close()
		lastErr = err
	}
	t.Fatalf("no shared TCP/UDP loopback port: %v", lastErr)
	return nil, nil
}

func TestDoHRewritesOnlyAllowedNames(t *testing.T) {
	listener, conn := listenDNSPair(t)
	dnsBackend := dns.Server{Listener: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		r := new(dns.Msg).SetReply(m)
		q := m.Question[0]
		if q.Name == "missing.example.com." {
			r.Rcode = dns.RcodeNameError
			w.WriteMsg(r)
			return
		}
		if q.Qtype == dns.TypeA {
			r.Answer = append(r.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 172},
				A: net.ParseIP("93.184.216.34")})
		}
		w.WriteMsg(r)
	})}
	go dnsBackend.ActivateAndServe()
	defer listener.Close()
	// Exercise the TCP fallback deterministically instead of waiting for
	// repeated localhost UDP timeouts (or hitting an unrelated UDP service).
	truncator := dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		r := new(dns.Msg).SetReply(m)
		r.Truncated = true
		_ = w.WriteMsg(r)
	})}
	go truncator.ActivateAndServe()
	defer truncator.Shutdown()

	var policy atomic.Pointer[routes]
	active := &routes{
		ip4: netip.MustParseAddr("8.8.8.8"), exact: map[string]bool{"api.example.net": true},
		suffix: map[string]bool{"example.com": true}, excludeSuffix: map[string]bool{"private.example.com": true},
	}
	policy.Store(active)
	h := dohHandler{
		path: "/test/dns-query", upstream: listener.Addr().String(), routes: &policy, active: make(chan struct{}, 1),
	}
	for _, tt := range []struct {
		name string
		kind uint16
		rr   string
		ttl  uint32
	}{
		{"sub.Example.com.", dns.TypeA, "8.8.8.8", 30},
		{"sub.Example.com.", dns.TypeAAAA, "", 0},
		{"sub.Example.com.", dns.TypeHTTPS, "", 0},
		{"api.example.net.", dns.TypeA, "8.8.8.8", 30},
		{"sub.api.example.net.", dns.TypeA, "93.184.216.34", 172},
		{"badexample.com.", dns.TypeA, "93.184.216.34", 172},
		{"sub.private.example.com.", dns.TypeA, "93.184.216.34", 172},
	} {
		m := new(dns.Msg).SetQuestion(tt.name, tt.kind)
		query, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		in := httptest.NewRequest(http.MethodGet, h.path+"?dns="+base64.RawURLEncoding.EncodeToString(query), nil)
		out := httptest.NewRecorder()
		h.ServeHTTP(out, in)
		reply := new(dns.Msg)
		if out.Code != http.StatusOK || out.Header().Get("Content-Type") != dnsMediaType ||
			reply.Unpack(out.Body.Bytes()) != nil || reply.Rcode != dns.RcodeSuccess || reply.Id != m.Id {
			t.Fatalf("%s: HTTP %d, DNS reply %v", tt.name, out.Code, reply)
		}
		if tt.rr == "" {
			if len(reply.Answer) != 0 {
				t.Fatalf("%s: expected no data: %v", tt.name, reply.Answer)
			}
		} else if len(reply.Answer) != 1 || !strings.HasSuffix(reply.Answer[0].String(), "\t"+tt.rr) ||
			reply.Answer[0].Header().Ttl != tt.ttl {
			t.Fatalf("%s: unexpected DNS answer: %v", tt.name, reply.Answer)
		}
	}

	missing := h.answer(context.Background(), new(dns.Msg).SetQuestion("missing.example.com.", dns.TypeA), true)
	if missing.Rcode != dns.RcodeNameError || len(missing.Answer) != 0 {
		t.Fatalf("suffix rule changed NXDOMAIN: %v", missing)
	}
	probe := new(dns.Msg).SetQuestion("api.example.net.", dns.TypeA)
	rr := h.answer(context.Background(), probe, false).Answer
	if len(rr) != 1 || rr[0].(*dns.A).A.String() != "93.184.216.34" {
		t.Fatalf("plain DoH response contained a rewritten address: %v", rr)
	}
	query, err := probe.Pack()
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, h.path+"/plain", bytes.NewReader(query))
	request.Header.Set("Content-Type", dnsMediaType)
	recorded := httptest.NewRecorder()
	h.ServeHTTP(recorded, request)
	if recorded.Code != http.StatusOK {
		t.Fatalf("valid POST query returned HTTP %d", recorded.Code)
	}
	response := new(dns.Msg)
	if response.Unpack(recorded.Body.Bytes()) != nil || len(response.Answer) != 1 ||
		response.Answer[0].(*dns.A).A.String() != "93.184.216.34" {
		t.Fatalf("plain DoH path returned an invalid answer: %v", response)
	}
	unpublished := *active
	unpublished.ip4 = netip.Addr{}
	policy.Store(&unpublished)
	rr = h.answer(context.Background(), probe, true).Answer
	if len(rr) != 1 || rr[0].(*dns.A).A.String() != "93.184.216.34" {
		t.Fatalf("unpublished SNI address must never appear in DNS: %v", rr)
	}
	listener.Close()
	if reply := h.answer(context.Background(), probe, true); reply.Rcode != dns.RcodeServerFailure {
		t.Fatalf("upstream failure reported as %s", dns.RcodeToString[reply.Rcode])
	}

	for _, tt := range []struct {
		path   string
		method string
		status int
	}{
		{"/dns-query", http.MethodGet, http.StatusNotFound},
		{h.path + "?dns=***", http.MethodGet, http.StatusBadRequest},
		{h.path, http.MethodPost, http.StatusUnsupportedMediaType},
	} {
		out := httptest.NewRecorder()
		h.ServeHTTP(out, httptest.NewRequest(tt.method, tt.path, nil))
		if out.Code != tt.status {
			t.Fatalf("wanted HTTP %d, got %d", tt.status, out.Code)
		}
	}
}

func TestRejectSpecialTargets(t *testing.T) {
	for _, address := range []string{
		"127.0.0.1", "10.1.1.1", "172.16.0.1", "192.168.3.4", "169.254.169.254",
		"100.100.100.200", "0.1.2.3", "::1", "fd00::1", "::ffff:8.8.8.8", "64:ff9b::a00:1",
	} {
		if publicAddress(netip.MustParseAddr(address)) {
			t.Fatalf("accepted non-public target %s", address)
		}
	}
}

func TestTLSClientHelloReplayPreservesCertificate(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "end-to-end TLS")
	}))
	defer backend.Close()

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	wait := make(chan error, 1)
	go func() {
		client, err := listener.AcceptTCP()
		if err != nil {
			wait <- err
			return
		}
		defer client.Close()
		client.SetDeadline(time.Now().Add(4 * time.Second))
		sni, prefix, err := readHello(context.Background(), client)
		if err != nil || sni != "example.com" {
			wait <- fmt.Errorf("unexpected SNI %q: %v", sni, err)
			return
		}
		destination := backend.Listener.Addr().(*net.TCPAddr)
		upstream, err := net.DialTCP("tcp4", nil, destination)
		if err != nil {
			wait <- err
			return
		}
		defer upstream.Close()
		upstream.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := upstream.Write(prefix); err != nil {
			wait <- err
			return
		}
		relayTLS(client, upstream)
		wait <- nil
	}()

	transport := backend.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", listener.Addr().String())
	}
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second}
	response, err := client.Get("https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	transport.CloseIdleConnections()
	if err := errors.Join(readErr, closeErr, <-wait); err != nil {
		t.Fatal(err)
	}
	if string(body) != "end-to-end TLS" || response.TLS.PeerCertificates[0].SerialNumber.Cmp(backend.Certificate().SerialNumber) != 0 {
		t.Fatal("relay altered the response or peer certificate")
	}
}

func TestDoHUsesUDPFirstWithTCPFallback(t *testing.T) {
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := udpConn.LocalAddr().(*net.UDPAddr).Port
	tcpListener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		udpConn.Close()
		t.Skipf("could not bind matching TCP port %d: %v", port, err)
	}
	defer udpConn.Close()
	defer tcpListener.Close()

	var udpHits, tcpHits atomic.Int32
	udpSrv := &dns.Server{PacketConn: udpConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		udpHits.Add(1)
		r := new(dns.Msg).SetReply(m)
		q := m.Question[0]
		if q.Name == "truncated.example.net." {
			r.Truncated = true
			w.WriteMsg(r)
			return
		}
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")}}
		w.WriteMsg(r)
	})}
	tcpSrv := &dns.Server{Listener: tcpListener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		tcpHits.Add(1)
		r := new(dns.Msg).SetReply(m)
		q := m.Question[0]
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.35")}}
		w.WriteMsg(r)
	})}
	go udpSrv.ActivateAndServe()
	go tcpSrv.ActivateAndServe()
	defer udpSrv.Shutdown()
	defer tcpSrv.Shutdown()

	addr := udpConn.LocalAddr().String()
	resp, err := exchangeUpstream(context.Background(), new(dns.Msg).SetQuestion("plain.example.net.", dns.TypeA), addr)
	if err != nil || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "93.184.216.34" {
		t.Fatalf("UDP-first query failed: %v, %v", resp, err)
	}
	if udpHits.Load() != 1 || tcpHits.Load() != 0 {
		t.Fatalf("expected UDP-only hit (udp=%d, tcp=%d)", udpHits.Load(), tcpHits.Load())
	}

	resp, err = exchangeUpstream(context.Background(), new(dns.Msg).SetQuestion("truncated.example.net.", dns.TypeA), addr)
	if err != nil || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "93.184.216.35" {
		t.Fatalf("TCP fallback after TC=1 failed: %v, %v", resp, err)
	}
	if udpHits.Load() != 2 || tcpHits.Load() != 1 {
		t.Fatalf("expected UDP then TCP fallback (udp=%d, tcp=%d)", udpHits.Load(), tcpHits.Load())
	}
}

func TestSNIRelayIdleTimeoutClosesStalledConnection(t *testing.T) {
	l1, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l1.Close()
	l2, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()

	c1, err := net.DialTCP("tcp4", nil, l1.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	s1, err := l1.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()

	c2, err := net.DialTCP("tcp4", nil, l2.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	s2, err := l2.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		relayTLSWithIdleTimeout(s1, c2, 150*time.Millisecond)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled SNI relay did not terminate after idle timeout")
	}
}

func TestAllowedClientUnmapsIPv4MappedLoopback(t *testing.T) {
	r := &routes{}
	if !r.allowedClient(netip.MustParseAddr("::ffff:127.0.0.1")) {
		t.Fatal("expected IPv4-mapped loopback ::ffff:127.0.0.1 to be allowed")
	}
	if r.allowedClient(netip.MustParseAddr("::ffff:203.0.113.5")) {
		t.Fatal("unexpectedly allowed unlisted IPv4-mapped client")
	}
}

func TestReadHelloRejectsTLS11(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		client := tls.Client(c1, &tls.Config{
			ServerName: "example.com",
			MinVersion: tls.VersionTLS11,
			MaxVersion: tls.VersionTLS11,
		})
		_ = client.Handshake()
		_ = c1.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := readHello(ctx, c2); !errors.Is(err, errTLSVersion) {
		t.Fatalf("expected errTLSVersion for TLS 1.1 ClientHello, got %v", err)
	}
}

func TestDoHPathNormalizesLowercaseAnd413And503(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	upper := strings.Repeat("AB", 32)
	if err := os.WriteFile(tokenFile, []byte(upper+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	path, err := dohPath(false, tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	want := "/" + strings.ToLower(upper) + "/dns-query"
	if path != want {
		t.Fatalf("expected lowercase path %q, got %q", want, path)
	}

	var policy atomic.Pointer[routes]
	policy.Store(&routes{exact: map[string]bool{}, suffix: map[string]bool{}})

	// Oversized POST must return 413 Request Entity Too Large.
	h := dohHandler{path: "/dns-query", upstream: "127.0.0.1:1", routes: &policy, active: make(chan struct{}, 1)}
	req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(make([]byte, dnsMaxSize+10)))
	req.Header.Set("Content-Type", dnsMediaType)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected HTTP 413 for oversized POST, got %d", rec.Code)
	}

	// Busy concurrency pool must return 503 with Retry-After: 1 for a valid query.
	validWire, err := new(dns.Msg).SetQuestion("busy.example.com.", dns.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	h.active <- struct{}{}
	recBusy := httptest.NewRecorder()
	h.ServeHTTP(recBusy, httptest.NewRequest(http.MethodGet, "/dns-query?dns="+base64.RawURLEncoding.EncodeToString(validWire), nil))
	if recBusy.Code != http.StatusServiceUnavailable || recBusy.Header().Get("Retry-After") != "1" {
		t.Fatalf("expected HTTP 503 with Retry-After: 1, got %d (%q)", recBusy.Code, recBusy.Header().Get("Retry-After"))
	}
}
