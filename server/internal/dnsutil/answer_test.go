// SPDX-License-Identifier: GPL-3.0-or-later

package dnsutil

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestResponseMatchesQuestion(t *testing.T) {
	q := new(dns.Msg).SetQuestion("Test.example.", dns.TypeA)
	r := new(dns.Msg).SetReply(q)
	r.Question[0].Name = strings.ToLower(q.Question[0].Name)
	if !Matches(q, r) {
		t.Fatal("case-insensitive answer rejected")
	}
	for _, invalid := range []func(*dns.Msg){
		func(r *dns.Msg) { r.Id++ },
		func(r *dns.Msg) { r.Response = false },
		func(r *dns.Msg) { r.Truncated = true },
		func(r *dns.Msg) { r.Opcode = dns.OpcodeNotify },
		func(r *dns.Msg) { r.Question = nil },
		func(r *dns.Msg) { r.Question[0].Qclass = dns.ClassCHAOS },
		func(r *dns.Msg) { r.Question[0].Qtype = dns.TypeAAAA },
		func(r *dns.Msg) { r.Question[0].Name = "other.example." },
	} {
		bad := r.Copy()
		invalid(bad)
		if Matches(q, bad) {
			t.Errorf("accepted unrelated response %v", bad)
		}
	}
}

func TestAliasChainBounds(t *testing.T) {
	var records []dns.RR
	for i := range 9 {
		records = append(records, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: fmt.Sprintf("n%d.example.", i), Class: dns.ClassINET, Rrtype: dns.TypeCNAME, Ttl: uint32(10 - i)},
			Target: fmt.Sprintf("n%d.example.", i+1),
		})
	}
	if name, ttl, ok := CanonicalTarget("n0.example.", records[:8], 30); !ok || name != "n8.example." || ttl != 3 {
		t.Fatal(name, ttl, ok)
	}
	if _, _, ok := CanonicalTarget("n0.example.", records, 30); ok {
		t.Error("excessive CNAME depth")
	}
	records[8].Header().Name = "n0.example."
	if _, _, ok := CanonicalTarget("n0.example.", records, 30); ok {
		t.Error("ambiguous chain accepted")
	}
}

func TestCanonicalTargetNormalizesNonFQDNTarget(t *testing.T) {
	records := []dns.RR{
		&dns.CNAME{
			Hdr:    dns.RR_Header{Name: "app.example.", Class: dns.ClassINET, Rrtype: dns.TypeCNAME, Ttl: 25},
			Target: "edge.example",
		},
	}
	target, ttl, ok := CanonicalTarget("app.example", records, 30)
	if !ok || target != "edge.example." || ttl != 25 {
		t.Fatalf("expected normalized FQDN edge.example. TTL 25, got target=%q ttl=%d ok=%v", target, ttl, ok)
	}
}

func FuzzCanonicalTarget(f *testing.F) {
	f.Add("a.example.", "b.example.", "c.example.")
	f.Add("loop.example.", "loop.example.", "")
	f.Fuzz(func(t *testing.T, qname, t1, t2 string) {
		var rrs []dns.RR
		if t1 != "" {
			rrs = append(rrs, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: qname, Class: dns.ClassINET, Rrtype: dns.TypeCNAME, Ttl: 10},
				Target: t1,
			})
		}
		if t2 != "" {
			rrs = append(rrs, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: t1, Class: dns.ClassINET, Rrtype: dns.TypeCNAME, Ttl: 5},
				Target: t2,
			})
		}
		_, _, _ = CanonicalTarget(qname, rrs, 60)
	})
}
