// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCNAMECycleReturnsServFailFromLookup(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		reply := new(dns.Msg).SetReply(m)
		reply.Answer = []dns.RR{
			&dns.CNAME{Hdr: dns.RR_Header{Name: "loop.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 30}, Target: "loop2.example."},
			&dns.CNAME{Hdr: dns.RR_Header{Name: "loop2.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 30}, Target: "loop.example."},
		}
		_ = w.WriteMsg(reply)
	})}
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()

	r := newResolver(conn.LocalAddr().String())
	ips, ttl, rcode := r.lookup("loop.example.")
	if len(ips) != 0 || ttl != 0 || rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL on CNAME cycle, got ips=%v ttl=%d rcode=%d", ips, ttl, rcode)
	}
}

func TestCacheHitTTLClampedToAtLeastOneSecond(t *testing.T) {
	r := newResolver("127.0.0.1:1")
	r.mu.Lock()
	r.ensureInitLocked()
	elem := r.lru.PushFront(&cachedAddress{
		key:     "expiring.example.",
		ips:     []net.IP{net.IPv4(93, 184, 216, 34)},
		expires: time.Now().Add(400 * time.Millisecond),
	})
	r.cache["expiring.example."] = elem
	r.mu.Unlock()

	ips, ttl, rcode := r.lookup("expiring.example.")
	if rcode != dns.RcodeSuccess || len(ips) == 0 || ttl < 1 {
		t.Fatalf("expected TTL >= 1 for sub-second unexpired cache hit, got ips=%v ttl=%d rcode=%d", ips, ttl, rcode)
	}
}
