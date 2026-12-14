// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/xalanawer/net-bridge/server/internal/dnsutil"
)

const (
	maxCacheEntries    = 4096
	maxConcurrentQuery = 64
	maxCacheTTL        = 600
	maxPendingQuery    = 4 * maxConcurrentQuery
)

type cachedAddress struct {
	key     string
	ip      net.IP
	expires time.Time
}

type lookupResult struct {
	ip    net.IP
	ttl   uint32
	rcode int
}

type inflightCall struct {
	done chan struct{}
	res  lookupResult
}

type resolver struct {
	upstream string
	mu       sync.Mutex
	cache    map[string]*list.Element
	lru      *list.List
	inflight map[string]*inflightCall
	sem      chan struct{}
	pending  chan struct{}
}

func newResolver(upstream string) *resolver {
	return &resolver{
		upstream: upstream,
		cache:    make(map[string]*list.Element),
		lru:      list.New(),
		inflight: make(map[string]*inflightCall),
		sem:      make(chan struct{}, maxConcurrentQuery),
		pending:  make(chan struct{}, maxPendingQuery),
	}
}

func (r *resolver) ensureInitLocked() {
	if r.cache == nil {
		r.cache = make(map[string]*list.Element)
	}
	if r.lru == nil {
		r.lru = list.New()
	}
	if r.inflight == nil {
		r.inflight = make(map[string]*inflightCall)
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:18055", "loopback UDP address")
	upstream := flag.String("upstream", "127.0.0.1:18054", "loopback DNS upstream")
	flag.Parse()
	bind, err := netip.ParseAddrPort(*listen)
	if err != nil || !bind.Addr().IsLoopback() || bind.Port() == 0 || bind.Addr().Zone() != "" {
		log.Fatal("listener must be a loopback address with a non-zero port")
	}
	target, err := netip.ParseAddrPort(*upstream)
	if err != nil || !target.Addr().IsLoopback() || target.Port() == 0 || target.Addr().Zone() != "" ||
		(target.Addr().Unmap() == bind.Addr().Unmap() && target.Port() == bind.Port()) {
		log.Fatal("upstream must be a separate loopback address with a non-zero port")
	}
	handler := newResolver(target.String())
	server := &dns.Server{Addr: bind.String(), Net: "udp", Handler: dns.HandlerFunc(handler.serve)}
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(signals)
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe() }()
	select {
	case err := <-errCh:
		if err != nil {
			log.Fatal(err)
		}
	case <-signals:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = server.ShutdownContext(ctx)
		cancel()
	}
}

func (r *resolver) serve(w dns.ResponseWriter, request *dns.Msg) {
	if request == nil || request.Response {
		return
	}
	reply := new(dns.Msg).SetReply(request)
	reply.RecursionAvailable = true
	reply.Compress = true
	if opt := request.IsEdns0(); opt != nil {
		reply.SetEdns0(1232, opt.Do())
	}
	if request.Opcode != dns.OpcodeQuery || len(request.Question) != 1 {
		reply.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(reply)
		return
	}
	question := request.Question[0]
	if question.Qclass != dns.ClassINET || (question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA) {
		reply.Rcode = dns.RcodeRefused
	} else if question.Qtype == dns.TypeA {
		ip, ttl, rcode := r.lookup(question.Name)
		reply.Rcode = rcode
		if ip != nil {
			reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{
				Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl,
			}, A: ip}}
		}
	}
	_ = w.WriteMsg(reply)
}

func (r *resolver) lookup(name string) (net.IP, uint32, int) {
	// The upstream semaphore limits distinct misses. Bound waiters on a
	// single stalled miss too, without blocking new incoming goroutines.
	if r.pending != nil {
		select {
		case r.pending <- struct{}{}:
			defer func() { <-r.pending }()
		default:
			return nil, 0, dns.RcodeServerFailure
		}
	}
	key := strings.ToLower(dns.Fqdn(name))
	r.mu.Lock()
	r.ensureInitLocked()
	now := time.Now()
	if elem, ok := r.cache[key]; ok {
		entry := elem.Value.(*cachedAddress)
		if now.Before(entry.expires) {
			r.lru.MoveToFront(elem)
			remaining := uint32(entry.expires.Sub(now) / time.Second)
			if remaining == 0 {
				remaining = 1
			}
			ip := entry.ip
			r.mu.Unlock()
			return ip, remaining, dns.RcodeSuccess
		}
		r.lru.Remove(elem)
		delete(r.cache, key)
	}
	if call, ok := r.inflight[key]; ok {
		r.mu.Unlock()
		<-call.done
		return call.res.ip, call.res.ttl, call.res.rcode
	}
	call := &inflightCall{done: make(chan struct{})}
	r.inflight[key] = call
	r.mu.Unlock()

	res := lookupResult{rcode: dns.RcodeServerFailure}
	defer func() {
		r.mu.Lock()
		call.res = res
		close(call.done)
		delete(r.inflight, key)
		if res.rcode == dns.RcodeSuccess && res.ip != nil && res.ttl > 0 {
			r.putCacheLocked(key, res.ip, res.ttl, time.Now())
		}
		r.mu.Unlock()
	}()
	res = r.resolveUpstream(key)
	return res.ip, res.ttl, res.rcode
}

func (r *resolver) putCacheLocked(key string, ip net.IP, ttl uint32, now time.Time) {
	r.ensureInitLocked()
	expires := now.Add(time.Duration(ttl) * time.Second)
	if elem, ok := r.cache[key]; ok {
		entry := elem.Value.(*cachedAddress)
		entry.ip = ip
		entry.expires = expires
		r.lru.MoveToFront(elem)
		return
	}
	r.evictIfFullLocked(now)
	elem := r.lru.PushFront(&cachedAddress{key: key, ip: ip, expires: expires})
	r.cache[key] = elem
}

func (r *resolver) resolveUpstream(key string) lookupResult {
	if r.sem != nil {
		select {
		case r.sem <- struct{}{}:
			defer func() { <-r.sem }()
		default:
			return lookupResult{rcode: dns.RcodeServerFailure}
		}
	}

	msg := new(dns.Msg).SetQuestion(key, dns.TypeA)
	msg.SetEdns0(1232, false)
	response, err := r.query(msg)
	if err != nil {
		return lookupResult{rcode: dns.RcodeServerFailure}
	}
	if response.Rcode != dns.RcodeSuccess {
		return lookupResult{rcode: response.Rcode}
	}
	selected, ttl, valid := extractPublicAFromChain(key, response.Answer)
	if !valid {
		return lookupResult{rcode: dns.RcodeServerFailure}
	}
	if selected == nil {
		return lookupResult{rcode: dns.RcodeSuccess}
	}
	return lookupResult{ip: selected, ttl: ttl, rcode: dns.RcodeSuccess}
}

func extractPublicAFromChain(qname string, answers []dns.RR) (net.IP, uint32, bool) {
	target, ttl, ok := dnsutil.CanonicalTarget(qname, answers, maxCacheTTL)
	if !ok {
		return nil, 0, false
	}

	var selected net.IP
	for _, rr := range answers {
		address, ok := rr.(*dns.A)
		if !ok || address.Hdr.Class != dns.ClassINET || !strings.EqualFold(address.Hdr.Name, target) {
			continue
		}
		ip := address.A.To4()
		if ip == nil || !isPublicIPv4(ip) {
			continue
		}
		ttl = min(ttl, address.Hdr.Ttl)
		if selected == nil || bytes.Compare(ip, selected) < 0 {
			selected = ip
		}
	}
	if selected == nil {
		return nil, 0, true
	}
	return append(net.IP(nil), selected...), ttl, true
}

var reservedIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

func isPublicIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip4)
	if !ok || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range reservedIPv4 {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func (r *resolver) evictIfFullLocked(now time.Time) {
	r.ensureInitLocked()
	if len(r.cache) < maxCacheEntries {
		return
	}
	// Inspect a bounded portion of the cold end. Entries also expire on
	// lookup. Scanning 4096 records per miss holds the global cache lock.
	elem := r.lru.Back()
	for i := 0; i < 8 && elem != nil; i++ {
		prev := elem.Prev()
		entry := elem.Value.(*cachedAddress)
		if !now.Before(entry.expires) {
			r.lru.Remove(elem)
			delete(r.cache, entry.key)
		}
		elem = prev
	}
	// If still at capacity, evict the least-recently-used entry in O(1).
	for len(r.cache) >= maxCacheEntries {
		oldest := r.lru.Back()
		if oldest == nil {
			break
		}
		entry := oldest.Value.(*cachedAddress)
		r.lru.Remove(oldest)
		delete(r.cache, entry.key)
	}
}

func (r *resolver) query(msg *dns.Msg) (*dns.Msg, error) {
	udp := &dns.Client{Timeout: 2 * time.Second, Net: "udp"}
	response, _, err := udp.Exchange(msg, r.upstream)
	if err == nil && dnsutil.Matches(msg, response) {
		return response, nil
	}
	// Fall back to TCP on UDP error, truncation, or malformed response.
	tcp := &dns.Client{Timeout: 4 * time.Second, Net: "tcp"}
	response, _, err = tcp.Exchange(msg, r.upstream)
	if err != nil {
		return nil, err
	}
	if !dnsutil.Matches(msg, response) {
		return nil, errors.New("incomplete or invalid upstream response")
	}
	return response, nil
}
