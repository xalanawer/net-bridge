// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestStrictRouteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.json")
	for _, data := range []string{
		"null", `{"exact":[],"exact":["test.example"]}`,
		"{}" + strings.Repeat(" ", maxRoutesFileSize-2) + "{}",
		`{"suffix":["co.uk"]}`, `{"exact":["*.example.com"]}`,
		`{"allowedClients":["0.0.0.0/0"]}`,
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadRoutes(path, true); err == nil {
			t.Errorf("accepted invalid routes starting %.50q", data)
		}
	}
	if _, err := loadRoutes("routes.example.json", false); err == nil {
		t.Error("accepted a public listener without client ACL")
	}
	if _, err := loadRoutes("routes.example.json", true); err != nil {
		t.Fatal(err)
	}
}

func exclusionPolicy(t testing.TB, count int) *routes {
	t.Helper()
	cfg := routeFile{Suffix: []string{"example.com"}, Exact: []string{"api.private.example.com"}, Exclude: []string{"*.private.example.com", "base.example.com"}}
	for i := range count {
		cfg.Exclude = append(cfg.Exclude, fmt.Sprintf("*.n%d.example.com", i))
	}
	path := filepath.Join(t.TempDir(), "routes.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := loadRoutes(path, true)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestExclusionPrecedence(t *testing.T) {
	r := exclusionPolicy(t, 5000)
	for host, want := range map[string]bool{
		"Api.pRIvate.Example.Com.": false, "private.example.com": false, "example.com": true, "base.example.com": false,
		"api.base.example.com": true, "api.n4999.example.com": false, "sub.notexample.com": false, "api.n5000.example.com": true,
	} {
		if r.allowedHost(host) != want {
			t.Errorf("%s: want %t", host, want)
		}
	}
}

func BenchmarkRouteExclusions(b *testing.B) {
	for _, n := range []int{10, 5000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			r := exclusionPolicy(b, n)
			b.ReportAllocs()
			for b.Loop() {
				if !r.allowedHost("api.example.com.") {
					b.Fatal("unexpected exclusion")
				}
			}
		})
	}
}

func TestSmartDNSFailureDoesNotReturnDirectHints(t *testing.T) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := dns.Server{PacketConn: c, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		q := m.Question[0]
		r := new(dns.Msg).SetReply(m)
		if q.Qtype == dns.TypeA {
			r.Rcode = dns.RcodeServerFailure
		} else if q.Qtype == dns.TypeAAAA {
			r.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}, AAAA: net.ParseIP("2606:4700:4700::1111")}}
		}
		_ = w.WriteMsg(r)
	})}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	var policy atomic.Pointer[routes]
	policy.Store(&routes{ip4: netip.MustParseAddr("8.8.8.8"), exact: map[string]bool{"api.example.com": true}})
	h := dohHandler{upstream: c.LocalAddr().String(), routes: &policy}
	for _, qtype := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
		q := new(dns.Msg).SetQuestion("api.example.com.", qtype)
		r := h.answer(context.Background(), q, true)
		if r.Rcode != dns.RcodeServerFailure || len(r.Answer) > 0 || r.Id != q.Id {
			t.Errorf("type %d: unexpected response on failed A lookup: %v", qtype, r)
		}
	}
}

func TestRelayableRecordsBelongToQuestion(t *testing.T) {
	q := new(dns.Msg).SetQuestion("api.example.com.", dns.TypeA)
	r := new(dns.Msg).SetReply(q)
	a := &dns.A{Hdr: dns.RR_Header{Name: "edge.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP("93.184.216.34")}
	r.Answer = []dns.RR{a}
	if _, ok := relayableTTL(r, &routes{}, nil, true); ok {
		t.Error("unrelated address triggered rewrite")
	}
	r.Answer = append(r.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 10}, Target: "Edge.EXAMPLE.com."})
	if ttl, ok := relayableTTL(r, &routes{}, nil, true); !ok || ttl != 10 {
		t.Error("valid CNAME was not followed")
	}
	a.Hdr.Class = dns.ClassCHAOS
	if _, ok := relayableTTL(r, &routes{}, nil, true); ok {
		t.Error("unrelated class triggered rewrite")
	}
}

func TestRacingConnectionsCloseLosers(t *testing.T) {
	const n = 16
	targets := make([]netip.Addr, n)
	for i := range targets {
		targets[i] = netip.MustParseAddr("127.0.0.1")
	}
	var started atomic.Int32
	ready := make(chan struct{})
	peers := make(chan net.Conn, n)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	winner := raceDials(ctx, targets, 0, func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, peer := net.Pipe()
		peers <- peer
		if started.Add(1) == n {
			close(ready)
		}
		select {
		case <-ready:
		case <-ctx.Done():
		}
		return client, nil
	})
	if winner == nil || started.Load() != n {
		t.Fatal("dials did not race")
	}
	winner.Close()
	deadline := time.Now().Add(2 * time.Second)
	for range n {
		peer := <-peers
		_ = peer.SetReadDeadline(deadline)
		_, err := peer.Read(make([]byte, 1))
		peer.Close()
		if err != io.EOF {
			t.Fatalf("unclosed connection: %v", err)
		}
	}
}

func FuzzServerRoutes(f *testing.F) {
	f.Add(`{"suffix":["example.com"],"exclude":["*.private.example.com"]}`, "abc.example.com")
	f.Add(`{"ipv4":"127.0.0.1"}`, "localhost")
	f.Add(`{"allowedClients":["::/0"]}`, "invalid")
	f.Add("null", "*.example.com")
	f.Fuzz(func(t *testing.T, data, name string) {
		r, err := parseRoutes(strings.NewReader(data), true)
		if err != nil {
			return
		}
		if r.allowedHost(name) && !validHost(canonicalHost(name)) {
			t.Fatal("accepted invalid hostname")
		}
		for _, ip := range []netip.Addr{r.ip4, r.ip6} {
			if ip.IsValid() && !publicAddress(ip) {
				t.Error("accepted invalid advertised address")
			}
		}
	})
}

func TestParallelDoHOverHTTP2(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		q := m.Question[0]
		r := new(dns.Msg).SetReply(m)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}, A: net.ParseIP("93.184.216.34")}}
		_ = w.WriteMsg(r)
	})}
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()
	var policy atomic.Pointer[routes]
	policy.Store(&routes{ip4: netip.MustParseAddr("8.8.8.8"), exact: map[string]bool{"api.example.com": true}})
	h := dohHandler{path: "/dns-query", upstream: socket.LocalAddr().String(), routes: &policy, active: make(chan struct{}, 32)}
	server := httptest.NewUnstartedServer(h)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	for _, n := range []int{1, 8, 24} {
		var wg sync.WaitGroup
		begin := time.Now()
		for i := range n {
			wg.Go(func() {
				path, expected := h.path, "8.8.8.8"
				if i%2 == 1 {
					path += "/plain"
					expected = "93.184.216.34"
				}
				for range 16 {
					q := new(dns.Msg).SetQuestion("api.example.com.", dns.TypeA)
					wire, err := q.Pack()
					if err != nil {
						t.Error(err)
						return
					}
					resp, err := client.Get(server.URL + path + "?dns=" + base64.RawURLEncoding.EncodeToString(wire))
					if err != nil {
						t.Error(err)
						return
					}
					data, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					r := new(dns.Msg)
					if err != nil || resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK || r.Unpack(data) != nil ||
						r.Id != q.Id || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != expected {
						t.Errorf("unexpected DoH response: %s %d, %v, %v", resp.Proto, resp.StatusCode, err, r)
						return
					}
				}
			})
		}
		wg.Wait()
		t.Logf("%d clients, %d loopback HTTP/2 DoH requests, elapsed %s", n, n*16, time.Since(begin))
	}
	if len(h.active) != 0 {
		t.Fatal("unreleased DoH slots")
	}
}
