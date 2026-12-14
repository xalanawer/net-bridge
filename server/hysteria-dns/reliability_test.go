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

func BenchmarkFullCacheChurn(b *testing.B) {
	r := newResolver("127.0.0.1:1")
	ip := net.IPv4(93, 184, 216, 34)
	now := time.Now()
	names := make([]string, maxCacheEntries*2)
	for i := range names {
		names[i] = fmt.Sprintf("host-%d.example.", i)
		if i < maxCacheEntries {
			r.putCacheLocked(names[i], ip, 30, now)
		}
	}
	i := maxCacheEntries
	b.ReportAllocs()
	for b.Loop() {
		r.putCacheLocked(names[i], ip, 30, now)
		i = (i + 1) % len(names)
	}
}

func TestZeroTTLIsNotCached(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	server := dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		requests.Add(1)
		r := new(dns.Msg).SetReply(m)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0}, A: net.ParseIP("93.184.216.34")}}
		_ = w.WriteMsg(r)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	r := newResolver(conn.LocalAddr().String())
	for range 2 {
		ip, ttl, code := r.lookup("nocache.example.")
		if code != dns.RcodeSuccess || ttl != 0 || ip == nil {
			t.Errorf("got %v TTL=%d rcode=%d", ip, ttl, code)
		}
	}
	if requests.Load() != 2 || len(r.cache) != 0 {
		t.Errorf("zero-TTL answer reused; %d upstream requests, %d cache entries", requests.Load(), len(r.cache))
	}
}

func TestRejectCNAMECycle(t *testing.T) {
	a := &dns.A{Hdr: dns.RR_Header{Name: "edge.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP("93.184.216.34")}
	cname := func(from, to string) *dns.CNAME {
		return &dns.CNAME{Hdr: dns.RR_Header{Name: from, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 20}, Target: to}
	}
	if ip, _, ok := extractPublicAFromChain("api.example.", []dns.RR{cname("api.example.", "edge.example."), cname("edge.example.", "api.example."), a}); ip != nil || ok {
		t.Error("accepted address or valid status from CNAME cycle")
	}
}

func TestPendingLookupSaturation(t *testing.T) {
	r := newResolver("127.0.0.1:1")
	for range cap(r.pending) {
		r.pending <- struct{}{}
	}
	if _, _, code := r.lookup("busy.example."); code != dns.RcodeServerFailure || len(r.inflight) != 0 {
		t.Fatal("saturated resolver accepted query")
	}
	<-r.pending
	r.putCacheLocked("test.example.", net.IPv4(93, 184, 216, 34), 60, time.Now())
	if _, _, code := r.lookup("test.example."); code != dns.RcodeSuccess || len(r.pending) != cap(r.pending)-1 {
		t.Fatal("resolver did not release its slot")
	}
}

func TestUDPRelayLoad(t *testing.T) {
	r := newResolver("127.0.0.1:1")
	want := net.IPv4(93, 184, 216, 34)
	r.putCacheLocked("load.example.", want, 120, time.Now())
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(r.serve)}
	go server.ActivateAndServe()
	defer server.Shutdown()
	for _, workers := range []int{1, 8, 32} {
		var wg sync.WaitGroup
		begin := time.Now()
		for range workers {
			wg.Go(func() {
				client := dns.Client{Net: "udp", Timeout: 2 * time.Second}
				for range 64 {
					q := new(dns.Msg).SetQuestion("Load.example.", dns.TypeA)
					reply, _, err := client.Exchange(q, conn.LocalAddr().String())
					if err != nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 || !reply.Answer[0].(*dns.A).A.Equal(want) {
						t.Errorf("unexpected reply: %v, %v", reply, err)
						return
					}
				}
			})
		}
		wg.Wait()
		t.Logf("%d clients, %d loopback UDP queries, elapsed %s", workers, workers*64, time.Since(begin))
	}
}
