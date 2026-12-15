// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestLookupKeepsAddressForTTL(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	upstream := &dns.Server{PacketConn: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		requests.Add(1)
		reply := new(dns.Msg).SetReply(m)
		for _, address := range []string{"10.0.0.1", "93.184.216.30", "93.184.216.10"} {
			reply.Answer = append(reply.Answer, &dns.A{Hdr: dns.RR_Header{
				Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30,
			}, A: net.ParseIP(address)})
		}
		_ = w.WriteMsg(reply)
	})}
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()

	r := newResolver(listener.LocalAddr().String())
	for _, host := range []string{"test.example.", "TEST.EXAMPLE."} {
		address, ttl, rcode := r.lookup(host)
		if !address.Equal(net.ParseIP("93.184.216.10")) || ttl > 30 || rcode != dns.RcodeSuccess {
			t.Fatalf("lookup returned %v, TTL %d, RCODE %d", address, ttl, rcode)
		}
	}
	if requests.Load() != 1 {
		t.Fatal("lookups within the TTL must reuse the cached address")
	}
}

func TestLookupFollowsCNAMEAndCapsTTL(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		reply := new(dns.Msg).SetReply(m)
		reply.Answer = []dns.RR{
			&dns.CNAME{
				Hdr:    dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 99999},
				Target: "edge.cdn.example.",
			},
			// Unrelated decoy A record with smaller IP must be ignored.
			&dns.A{
				Hdr: dns.RR_Header{Name: "other.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("1.1.1.1"),
			},
			&dns.A{
				Hdr: dns.RR_Header{Name: "edge.cdn.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 86400},
				A:   net.ParseIP("93.184.216.34"),
			},
		}
		_ = w.WriteMsg(reply)
	})}
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()

	r := newResolver(listener.LocalAddr().String())
	ip, ttl, rcode := r.lookup("app.example.")
	if rcode != dns.RcodeSuccess || !ip.Equal(net.ParseIP("93.184.216.34")) {
		t.Fatalf("expected 93.184.216.34 via CNAME chain, got %v (rcode %d)", ip, rcode)
	}
	if ttl > maxCacheTTL {
		t.Fatalf("expected TTL capped at %d, got %d", maxCacheTTL, ttl)
	}
}

func TestLookupSingleflightDeduplicatesConcurrentMisses(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	upstream := &dns.Server{PacketConn: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		requests.Add(1)
		time.Sleep(60 * time.Millisecond)
		reply := new(dns.Msg).SetReply(m)
		reply.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("93.184.216.34"),
		}}
		_ = w.WriteMsg(reply)
	})}
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()

	r := newResolver(listener.LocalAddr().String())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip, _, rcode := r.lookup("burst.example.")
			if rcode != dns.RcodeSuccess || !ip.Equal(net.ParseIP("93.184.216.34")) {
				t.Errorf("unexpected result: %v, %d", ip, rcode)
			}
		}()
	}
	wg.Wait()
	if requests.Load() != 1 {
		t.Fatalf("expected 1 upstream query via singleflight, got %d", requests.Load())
	}
}

func TestLookupEvictsLRUWhenCacheFull(t *testing.T) {
	r := newResolver("127.0.0.1:1")
	now := time.Now()
	// Insert "cold.example." first (with LONG TTL!), then fill remaining slots with short TTLs.
	r.putCacheLocked("cold.example.", net.IPv4(93, 184, 216, 1), 600, now)
	for i := 1; i < maxCacheEntries; i++ {
		r.putCacheLocked(fmt.Sprintf("hot-%d.example.", i), net.IPv4(93, 184, 216, 2), 30, now)
	}
	r.evictIfFullLocked(now)
	if len(r.cache) != maxCacheEntries-1 {
		t.Fatalf("expected cache size %d after eviction, got %d", maxCacheEntries-1, len(r.cache))
	}
	if _, exists := r.cache["cold.example."]; exists {
		t.Fatal("expected least-recently-used entry to be evicted even when it has a long TTL")
	}
}

func TestCacheHitSurvivesFullPendingQueue(t *testing.T) {
	r := newResolver("127.0.0.1:1")
	for range cap(r.pending) {
		r.pending <- struct{}{}
	}
	r.putCacheLocked("example.net.", net.IPv4(8, 8, 4, 4), 60, time.Now())
	if ip, _, code := r.lookup("EXAMPLE.NET"); code != dns.RcodeSuccess || !ip.Equal(net.IPv4(8, 8, 4, 4)) {
		t.Fatal(ip, code)
	}
	if _, _, code := r.lookup("cold.example.net"); code != dns.RcodeServerFailure || r.busy.Load() != 1 || r.hits.Load() != 1 {
		t.Fatal(code)
	}
}

func TestBoundedPublicAddresses(t *testing.T) {
	var answers []dns.RR
	for i := 200; i > 0; i-- {
		rr := &dns.A{Hdr: dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: uint32(220 - i)}, A: net.IPv4(8, 8, 4, byte(i))}
		answers = append(answers, rr, rr)
	}
	ips, ttl, valid := extractPublicAsFromChain("a.example.", answers)
	if !valid || ttl != 20 || len(ips) != 4 || cap(ips) > maxCachedIPs {
		t.Fatal(ips, ttl, valid)
	}
	for i, ip := range ips {
		if !ip.Equal(net.IPv4(8, 8, 4, byte(i+1))) {
			t.Fatal(ips)
		}
	}
}
