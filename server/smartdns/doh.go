// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/xalanawer/net-bridge/server/internal/dnsutil"
)

const dnsMediaType = "application/dns-message"
const dnsMaxSize = 65535

// serverMetrics holds privacy-safe aggregate counters (no domain names, IPs, or tokens).
type serverMetrics struct {
	dohRequests      atomic.Uint64
	dohRewritten     atomic.Uint64
	dohPlain         atomic.Uint64
	dohBusy          atomic.Uint64
	dohErrors        atomic.Uint64
	sniAccepted      atomic.Uint64
	sniRejected      atomic.Uint64
	sniPerIPRejected atomic.Uint64
	sniLimitRejected atomic.Uint64
	sniDialFailed    atomic.Uint64
	sniActive        atomic.Int64
}

type dohHandler struct {
	path     string
	pathPtr  *atomic.Pointer[string]
	upstream string
	routes   *atomic.Pointer[routes]
	active   chan struct{}
	local    map[netip.Addr]bool
	localPtr *atomic.Pointer[map[netip.Addr]bool]
	metrics  *serverMetrics
}

func (h dohHandler) currentPath() string {
	if h.pathPtr != nil {
		if p := h.pathPtr.Load(); p != nil {
			return *p
		}
	}
	return h.path
}

func (h dohHandler) localSet() map[netip.Addr]bool {
	if h.localPtr != nil {
		if p := h.localPtr.Load(); p != nil {
			return *p
		}
	}
	return h.local
}

func (h dohHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	activePath := h.currentPath()
	requestPath := []byte(r.URL.EscapedPath())
	smart := subtle.ConstantTimeCompare(requestPath, []byte(activePath)) == 1
	plain := subtle.ConstantTimeCompare(requestPath, []byte(activePath+"/plain")) == 1
	if !smart && !plain {
		http.NotFound(w, r)
		return
	}
	var data []byte
	var err error
	switch r.Method {
	case http.MethodGet:
		query := r.URL.Query()
		if len(query["dns"]) != 1 || len(query["dns"][0]) > base64.RawURLEncoding.EncodedLen(dnsMaxSize) {
			http.Error(w, "invalid DNS query", http.StatusBadRequest)
			return
		}
		data, err = base64.RawURLEncoding.Strict().DecodeString(query["dns"][0])
	case http.MethodPost:
		mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mediaType != dnsMediaType {
			http.Error(w, "use "+dnsMediaType, http.StatusUnsupportedMediaType)
			return
		}
		data, err = io.ReadAll(http.MaxBytesReader(w, r.Body, dnsMaxSize))
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				http.Error(w, "DNS query too large", http.StatusRequestEntityTooLarge)
				return
			}
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	request := new(dns.Msg)
	if err != nil || request.Unpack(data) != nil || request.Response || request.Opcode != dns.OpcodeQuery ||
		len(request.Question) != 1 || request.Question[0].Qclass != dns.ClassINET {
		http.Error(w, "invalid DNS query", http.StatusBadRequest)
		return
	}
	switch request.Question[0].Qtype {
	case dns.TypeAXFR, dns.TypeIXFR:
		http.Error(w, "unsupported DNS query type", http.StatusBadRequest)
		return
	}

	// Acquire the upstream resolver slot only after the client request has been
	// fully read and validated so slow or malformed POSTs cannot starve DoH.
	select {
	case h.active <- struct{}{}:
		defer func() { <-h.active }()
	default:
		if h.metrics != nil {
			h.metrics.dohBusy.Add(1)
		}
		w.Header().Set("Retry-After", "1")
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	if h.metrics != nil {
		h.metrics.dohRequests.Add(1)
		if !smart {
			h.metrics.dohPlain.Add(1)
		}
	}

	reply := h.answer(r.Context(), request, smart)
	if h.metrics != nil && reply.Rcode == dns.RcodeServerFailure {
		h.metrics.dohErrors.Add(1)
	}
	reply.Compress = true
	result, err := reply.Pack()
	if err != nil {
		http.Error(w, "cannot encode DNS answer", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", dnsMediaType)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(result)
}

func (h dohHandler) forwardUpstream(ctx context.Context, request *dns.Msg) *dns.Msg {
	q := request.Question[0]
	upstream := new(dns.Msg).SetQuestion(q.Name, q.Qtype)
	upstream.RecursionDesired = request.RecursionDesired
	upstream.CheckingDisabled = request.CheckingDisabled
	if opt := request.IsEdns0(); opt != nil {
		upstream.SetEdns0(1232, opt.Do())
	}
	response, err := exchangeUpstream(ctx, upstream, h.upstream)
	if err != nil {
		return syntheticError(request, dns.RcodeServerFailure)
	}
	response.Id = request.Id
	response.Compress = true
	return response
}

func syntheticError(request *dns.Msg, rcode int) *dns.Msg {
	result := new(dns.Msg).SetRcode(request, rcode)
	result.RecursionAvailable = true
	result.Compress = true
	if opt := request.IsEdns0(); opt != nil {
		result.SetEdns0(1232, opt.Do())
	}
	return result
}

func syntheticReply(request *dns.Msg, answers ...dns.RR) *dns.Msg {
	result := new(dns.Msg).SetReply(request)
	result.RecursionAvailable = true
	result.Compress = true
	if opt := request.IsEdns0(); opt != nil {
		result.SetEdns0(1232, opt.Do())
	}
	result.Answer = answers
	return result
}

func (h dohHandler) answer(ctx context.Context, request *dns.Msg, smart bool) *dns.Msg {
	q := request.Question[0]
	policy := h.routes.Load()
	if !smart || !(policy.ip4.IsValid() || policy.ip6.IsValid()) || !policy.allowedHost(q.Name) {
		return h.forwardUpstream(ctx, request)
	}
	// The plain endpoint remains transparent. For a selected name, failure
	// of an origin lookup must never fall back to direct addresses or hints.
	switch q.Qtype {
	case dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
	case dns.TypeANY:
		return syntheticError(request, dns.RcodeRefused)
	default:
		return h.forwardUpstream(ctx, request)
	}
	if !request.RecursionDesired {
		return syntheticError(request, dns.RcodeRefused)
	}
	if (q.Qtype == dns.TypeA && !policy.ip4.IsValid()) ||
		(q.Qtype == dns.TypeAAAA && !policy.ip6.IsValid()) ||
		q.Qtype == dns.TypeHTTPS || q.Qtype == dns.TypeSVCB {
		// Probe an advertised family to preserve upstream errors and NXDOMAIN.
		family := uint16(dns.TypeA)
		if !policy.ip4.IsValid() {
			family = dns.TypeAAAA
		}
		probe := new(dns.Msg).SetQuestion(q.Name, family)
		probe.SetEdns0(1232, false)
		probe.CheckingDisabled = request.CheckingDisabled
		resp := h.forwardUpstream(ctx, probe)
		if resp.Rcode != dns.RcodeSuccess {
			return syntheticError(request, resp.Rcode)
		}
		return syntheticReply(request)
	}

	resp := h.forwardUpstream(ctx, request)
	if resp.Rcode != dns.RcodeSuccess {
		return resp
	}
	ttl, ok := relayableTTL(resp, policy, h.localSet(), q.Qtype == dns.TypeA)
	if !ok {
		return syntheticReply(request)
	}
	header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: ttl}
	if h.metrics != nil {
		h.metrics.dohRewritten.Add(1)
	}
	if q.Qtype == dns.TypeA {
		return syntheticReply(request, &dns.A{Hdr: header, A: net.IP(policy.ip4.AsSlice())})
	}
	return syntheticReply(request, &dns.AAAA{Hdr: header, AAAA: net.IP(policy.ip6.AsSlice())})
}

func relayableTTL(resp *dns.Msg, policy *routes, local map[netip.Addr]bool, wantV4 bool) (uint32, bool) {
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Question) != 1 {
		return 0, false
	}
	target, ttl, ok := dnsutil.CanonicalTarget(resp.Question[0].Name, resp.Answer, 30)
	if !ok {
		return 0, false
	}
	found := false
	for _, rr := range resp.Answer {
		hdr := rr.Header()
		if hdr.Class != dns.ClassINET || !strings.EqualFold(hdr.Name, target) {
			continue
		}
		var ip net.IP
		switch rec := rr.(type) {
		case *dns.A:
			if wantV4 {
				ip = rec.A.To4()
			}
		case *dns.AAAA:
			if !wantV4 && rec.AAAA.To4() == nil {
				ip = rec.AAAA.To16()
			}
		}
		if addr, ok := netip.AddrFromSlice(ip); ok && canRelayTo(addr, policy, local) {
			found = true
			ttl = min(ttl, hdr.Ttl)
		}
	}
	return ttl, found
}

func exchangeUpstream(ctx context.Context, query *dns.Msg, address string) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	udp := dns.Client{Net: "udp", Timeout: 1500 * time.Millisecond}
	response, _, err := udp.ExchangeContext(ctx, query, address)
	if err == nil && dnsutil.Matches(query, response) {
		return response, nil
	}
	tcp := dns.Client{Net: "tcp", Timeout: 5 * time.Second}
	response, _, err = tcp.ExchangeContext(ctx, query, address)
	if err == nil && !dnsutil.Matches(query, response) {
		return nil, errors.New("invalid upstream DNS response")
	}
	return response, err
}
