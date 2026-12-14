// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// buildRawClientHello constructs a minimal TLS ClientHello with configurable
// legacy version and supported_versions list (including GREASE values).
func buildRawClientHello(legacyVersion uint16, sni string, supportedVersions []uint16) []byte {
	var exts bytes.Buffer
	if sni != "" {
		var sniExt bytes.Buffer
		sniBytes := []byte(sni)
		// server_name_list length = 1 (type) + 2 (len) + len(sni)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(3+len(sniBytes)))
		sniExt.WriteByte(0) // host_name
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)))
		sniExt.Write(sniBytes)
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000)) // server_name
		_ = binary.Write(&exts, binary.BigEndian, uint16(sniExt.Len()))
		exts.Write(sniExt.Bytes())
	}
	if len(supportedVersions) > 0 {
		var sv bytes.Buffer
		sv.WriteByte(byte(len(supportedVersions) * 2))
		for _, v := range supportedVersions {
			_ = binary.Write(&sv, binary.BigEndian, v)
		}
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x002b)) // supported_versions
		_ = binary.Write(&exts, binary.BigEndian, uint16(sv.Len()))
		exts.Write(sv.Bytes())
	}

	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, legacyVersion)
	body.Write(make([]byte, 32)) // random
	body.WriteByte(0)            // session id len
	_ = binary.Write(&body, binary.BigEndian, uint16(2))
	_ = binary.Write(&body, binary.BigEndian, uint16(0xc02f)) // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	body.Write([]byte{1, 0})                                  // compression methods: null
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	n := body.Len()
	hs.Write([]byte{byte(n >> 16), byte(n >> 8), byte(n)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.WriteByte(0x16) // Handshake
	_ = binary.Write(&rec, binary.BigEndian, uint16(0x0301))
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestReadHelloRejectsGREASEWithTLS11(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Legacy TLS 1.1 + supported_versions containing GREASE 0x9a9a and TLS 1.1 0x0302.
	hello := buildRawClientHello(0x0302, "example.com", []uint16{0x9a9a, 0x0302})
	go func() {
		_, _ = c1.Write(hello)
		_ = c1.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := readHello(ctx, c2); !errors.Is(err, errTLSVersion) {
		t.Fatalf("expected errTLSVersion for GREASE + TLS 1.1 ClientHello, got %v", err)
	}
}

func TestCapHappyEyeballsTargetsBoundsAndDeduplicates(t *testing.T) {
	var targets []netip.Addr
	for i := 1; i <= 12; i++ {
		targets = append(targets, netip.MustParseAddr(fmt.Sprintf("93.184.216.%d", i)))
		targets = append(targets, netip.MustParseAddr(fmt.Sprintf("93.184.216.%d", i))) // duplicate
		targets = append(targets, netip.MustParseAddr(fmt.Sprintf("2606:2800:220:1::%x", i)))
	}
	got := capHappyEyeballsTargets(targets)
	if len(got) != maxHappyEyeballsPerFamily*2 {
		t.Fatalf("expected %d capped targets, got %d", maxHappyEyeballsPerFamily*2, len(got))
	}
	seen := make(map[netip.Addr]bool)
	var v4, v6 int
	for _, a := range got {
		if seen[a] {
			t.Fatalf("duplicate address %v in capped targets", a)
		}
		seen[a] = true
		if a.Is4() {
			v4++
		} else {
			v6++
		}
	}
	if v4 != maxHappyEyeballsPerFamily || v6 != maxHappyEyeballsPerFamily {
		t.Fatalf("expected %d v4 and %d v6, got %d/%d", maxHappyEyeballsPerFamily, maxHappyEyeballsPerFamily, v4, v6)
	}
}

func TestRelayTLSContextAbortTerminatesImmediately(t *testing.T) {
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

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayTLSWithContext(ctx, s1, c2, 10*time.Second)
	}()
	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	cancel()
	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("shutdown abort took too long: %s", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relayTLSWithContext did not abort on context cancellation")
	}
}

func TestDoHInvalidPOSTDoesNotConsumeActiveSlotAndSyntheticErrorsHaveRAAndEDNS0(t *testing.T) {
	var policy atomic.Pointer[routes]
	policy.Store(&routes{ip4: netip.MustParseAddr("8.8.8.8"), exact: map[string]bool{"api.example.com": true}})
	h := dohHandler{path: "/dns-query", upstream: "127.0.0.1:1", routes: &policy, active: make(chan struct{}, 1)}
	// Fill the active slot completely.
	h.active <- struct{}{}
	defer func() { <-h.active }()

	// Invalid POST body must fail with 400 (NOT 503), proving slot is acquired only after validation.
	req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader([]byte{0x01, 0x02}))
	req.Header.Set("Content-Type", dnsMediaType)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid POST even when active pool is full, got %d", rec.Code)
	}

	// Verify syntheticError preserves RA=1, Compress=true, and EDNS0 OPT.
	q := new(dns.Msg).SetQuestion("api.example.com.", dns.TypeANY)
	q.SetEdns0(4096, true)
	resp := h.answer(context.Background(), q, true)
	if resp.Rcode != dns.RcodeRefused || !resp.RecursionAvailable || !resp.Compress || resp.IsEdns0() == nil {
		t.Fatalf("syntheticError missing RA/Compress/EDNS0: rcode=%d ra=%v compress=%v edns=%v",
			resp.Rcode, resp.RecursionAvailable, resp.Compress, resp.IsEdns0() != nil)
	}
}

func TestValidHostRejectsNumericTLD(t *testing.T) {
	for _, bad := range []string{"1.2.3", "01.02.03.04", "sub.1234"} {
		if validHost(bad) {
			t.Errorf("validHost(%q) unexpectedly accepted numeric TLD", bad)
		}
	}
	if !validHost("123.example.com") {
		t.Error("validHost rejected valid alphanumeric hostname")
	}
}

func FuzzReadHello(f *testing.F) {
	f.Add(buildRawClientHello(0x0303, "example.com", []uint16{0x0304, 0x0303}))
	f.Add(buildRawClientHello(0x0302, "example.com", []uint16{0x9a9a, 0x0302}))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > helloLimit+128 {
			return
		}
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() {
			_, _ = c1.Write(data)
			_ = c1.Close()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_, _, _ = readHello(ctx, c2)
	})
}
