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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	maxCachedIPs       = 4
)

type cachedAddress struct {
	key     string
	ips     []net.IP
	expires time.Time
}

type lookupResult struct {
	ips   []net.IP
	ttl   uint32
	rcode int
}

type inflightCall struct {
	done chan struct{}
	res  lookupResult
}

type resolver struct {
	hits, misses, busy, failures, evictions atomic.Uint64
	upstream                                string
	maxCache                                int
	mu                                      sync.Mutex
	cache                                   map[string]*list.Element
	lru                                     *list.List
	inflight                                map[string]*inflightCall
	sem                                     chan struct{}
	pending                                 chan struct{}
}

func newResolver(upstream string) *resolver {
	return &resolver{
		upstream: upstream,
		maxCache: maxCacheEntries,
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
	limit := flag.Int("max-concurrent", maxConcurrentQuery, "maximum concurrent upstream queries")
	pendingLimit := flag.Int("max-pending", maxPendingQuery, "maximum pending cache-miss queries")
	cacheLimit := flag.Int("max-cache", maxCacheEntries, "maximum cached host entries")
	interval := flag.Duration("metrics-interval", 0, "log aggregate counts, 0 to disable")
	flag.Parse()
	if *limit < 1 || *pendingLimit < *limit || *pendingLimit > 4096 || *cacheLimit < 64 || *cacheLimit > 65536 || (*interval != 0 && *interval < time.Second) {
		log.Fatal("invalid concurrency, cache limit, or metrics interval")
	}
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
	handler.maxCache = *cacheLimit
	handler.sem = make(chan struct{}, *limit)
	handler.pending = make(chan struct{}, *pendingLimit)
	if *interval > 0 {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			t := time.NewTicker(*interval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					handler.mu.Lock()
					cacheLen := len(handler.cache)
					handler.mu.Unlock()
					log.Printf("hits=%d misses=%d busy=%d failures=%d evictions=%d cache=%d pending=%d active=%d",
						handler.hits.Load(), handler.misses.Load(), handler.busy.Load(), handler.failures.Load(),
						handler.evictions.Load(), cacheLen, len(handler.pending), len(handler.sem))
				}
			}
		}()
	}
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
		ips, ttl, rcode := r.lookupAll(question.Name)
		reply.Rcode = rcode
		if len(ips) > 0 {
			reply.Answer = make([]dns.RR, 0, len(ips))
			for _, ip := range ips {
				reply.Answer = append(reply.Answer, &dns.A{Hdr: dns.RR_Header{
					Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl,
				}, A: ip})
			}
		}
	}
	_ = w.WriteMsg(reply)
}

func (r *resolver) lookup(name string) (net.IP, uint32, int) {
	ips, ttl, rcode := r.lookupAll(name)
	if len(ips) == 0 {
		return nil, ttl, rcode
	}
	return ips[0], ttl, rcode
}

func (r *resolver) lookupAll(name string) ([]net.IP, uint32, int) {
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
			r.hits.Add(1)
			ips := entry.ips
			r.mu.Unlock()
			return ips, remaining, dns.RcodeSuccess
		}
		r.lru.Remove(elem)
		delete(r.cache, key)
	}
	r.misses.Add(1)
	// The upstream semaphore limits distinct misses. Bound waiters on a
	// single stalled miss too, without blocking new incoming goroutines.
	if r.pending != nil {
		select {
		case r.pending <- struct{}{}:
			defer func() { <-r.pending }()
		default:
			r.mu.Unlock()
			r.busy.Add(1)
			return nil, 0, dns.RcodeServerFailure
		}
	}
	if call, ok := r.inflight[key]; ok {
		r.mu.Unlock()
		<-call.done
		return call.res.ips, call.res.ttl, call.res.rcode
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
		if res.rcode == dns.RcodeSuccess && len(res.ips) > 0 && res.ttl > 0 {
			r.putCacheMultiLocked(key, res.ips, res.ttl, time.Now())
		}
		r.mu.Unlock()
	}()
	res = r.resolveUpstream(key)
	if res.rcode == dns.RcodeServerFailure {
		r.failures.Add(1)
	}
	return res.ips, res.ttl, res.rcode
}

func (r *resolver) putCacheLocked(key string, ip net.IP, ttl uint32, now time.Time) {
	r.putCacheMultiLocked(key, []net.IP{ip}, ttl, now)
}

func (r *resolver) putCacheMultiLocked(key string, ips []net.IP, ttl uint32, now time.Time) {
	r.ensureInitLocked()
	expires := now.Add(time.Duration(ttl) * time.Second)
	if elem, ok := r.cache[key]; ok {
		entry := elem.Value.(*cachedAddress)
		entry.ips = ips
		entry.expires = expires
		r.lru.MoveToFront(elem)
		return
	}
	r.evictIfFullLocked(now)
	elem := r.lru.PushFront(&cachedAddress{key: key, ips: ips, expires: expires})
	r.cache[key] = elem
}

func (r *resolver) resolveUpstream(key string) lookupResult {
	if r.sem != nil {
		select {
		case r.sem <- struct{}{}:
			defer func() { <-r.sem }()
		default:
			r.busy.Add(1)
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
	selected, ttl, valid := extractPublicAsFromChain(key, response.Answer)
	if !valid {
		return lookupResult{rcode: dns.RcodeServerFailure}
	}
	if len(selected) == 0 {
		return lookupResult{rcode: dns.RcodeSuccess}
	}
	return lookupResult{ips: selected, ttl: ttl, rcode: dns.RcodeSuccess}
}

func extractPublicAFromChain(qname string, answers []dns.RR) (net.IP, uint32, bool) {
	ips, ttl, ok := extractPublicAsFromChain(qname, answers)
	if !ok || len(ips) == 0 {
		return nil, ttl, ok
	}
	return ips[0], ttl, true
}

// extractPublicAsFromChain preserves deterministic primary ordering (smallest
// public IPv4 first for UDP stickiness) while retaining up to maxCachedIPs
// alternate public addresses. Reachability is known only to the client.
func extractPublicAsFromChain(qname string, answers []dns.RR) ([]net.IP, uint32, bool) {
	target, ttl, ok := dnsutil.CanonicalTarget(qname, answers, maxCacheTTL)
	if !ok {
		return nil, 0, false
	}

	found := make([]net.IP, 0, maxCachedIPs)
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
		// Retain only the four smallest unique addresses, even if a large
		// TCP response contains thousands of records. TTL still covers all.
		pos, exists := slices.BinarySearchFunc(found, ip, func(a, b net.IP) int { return bytes.Compare(a, b) })
		if exists || pos >= maxCachedIPs {
			continue
		}
		if len(found) < maxCachedIPs {
			found = append(found, nil)
		}
		copy(found[pos+1:], found[pos:])
		found[pos] = ip
	}
	if len(found) == 0 {
		return nil, 0, true
	}
	for i, ip := range found {
		found[i] = slices.Clone(ip)
	}
	return found, ttl, true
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
	limit := r.maxCache
	if limit <= 0 {
		limit = maxCacheEntries
	}
	if len(r.cache) < limit {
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
			r.evictions.Add(1)
		}
		elem = prev
	}
	// If still at capacity, evict the least-recently-used entry in O(1).
	for len(r.cache) >= limit {
		oldest := r.lru.Back()
		if oldest == nil {
			break
		}
		entry := oldest.Value.(*cachedAddress)
		r.lru.Remove(oldest)
		delete(r.cache, entry.key)
		r.evictions.Add(1)
	}
}

func (r *resolver) query(msg *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	udp := &dns.Client{Timeout: 1500 * time.Millisecond, Net: "udp"}
	response, _, err := udp.ExchangeContext(ctx, msg, r.upstream)
	if err == nil && dnsutil.Matches(msg, response) {
		return response, nil
	}
	// Fall back to TCP on UDP error, truncation, or malformed response.
	tcp := &dns.Client{Timeout: 4 * time.Second, Net: "tcp"}
	response, _, err = tcp.ExchangeContext(ctx, msg, r.upstream)
	if err != nil {
		return nil, err
	}
	if !dnsutil.Matches(msg, response) {
		return nil, errors.New("incomplete or invalid upstream response")
	}
	return response, nil
}
