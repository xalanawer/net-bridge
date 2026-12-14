// SPDX-License-Identifier: GPL-3.0-or-later

// Package dnsutil validates DNS responses used by both NetBridge relays.
package dnsutil

import (
	"strings"

	"github.com/miekg/dns"
)

func Matches(query, reply *dns.Msg) bool {
	if reply == nil || !reply.Response || reply.Truncated || reply.Id != query.Id ||
		reply.Opcode != query.Opcode || len(query.Question) != 1 || len(reply.Question) != 1 {
		return false
	}
	q, r := query.Question[0], reply.Question[0]
	return q.Qclass == r.Qclass && q.Qtype == r.Qtype && strings.EqualFold(q.Name, r.Name)
}

// CanonicalTarget walks only the IN alias chain rooted at the question.
// The TTL ceiling also includes every CNAME on the path. Bound the depth
// even for malformed cycles and reject ambiguous branches.
func CanonicalTarget(name string, answers []dns.RR, ttl uint32) (string, uint32, bool) {
	const maxCNAMEHops = 8
	target := dns.Fqdn(name)
	for hop := 0; hop <= maxCNAMEHops; hop++ {
		var next string
		for _, rr := range answers {
			alias, ok := rr.(*dns.CNAME)
			if !ok || alias.Hdr.Class != dns.ClassINET || !strings.EqualFold(alias.Hdr.Name, target) {
				continue
			}
			if alias.Target == "" {
				return "", 0, false
			}
			cand := dns.Fqdn(alias.Target)
			if next != "" && !strings.EqualFold(next, cand) {
				return "", 0, false
			}
			next = cand
			ttl = min(ttl, alias.Hdr.Ttl)
		}
		if next == "" {
			return target, ttl, true
		}
		target = next
	}
	return "", 0, false
}
