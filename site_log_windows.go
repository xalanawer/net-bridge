// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"time"
)

// A visit represents selection of an outbound, not an HTTP response.
// Only these fields cross the worker pipe. Never forward raw engine output.
type siteVisit struct {
	Host string
	Via  string
}

const (
	viaDNS             = "DNS"
	viaProxy           = "Proxy"
	viaDNSProxy        = "DNS → Proxy"
	viaDNSDirect       = "DNS → Direct"
	siteBatchSize      = 32
	siteRepeatInterval = 3 * time.Second
)

func (v siteVisit) valid() bool {
	switch v.Via {
	case viaDNS, viaProxy, viaDNSProxy, viaDNSDirect:
		return validDomainHost(v.Host)
	}
	return false
}

type siteFlow struct {
	id     uint32
	host   string
	active bool
}

// sing-box 1.14 logs the original name before smart-tcp replaces it
// with the ingress IP. Correlate by connection ID even when lines interleave.
// Bound all state. On collision or overload, drop observations, never traffic.
type siteLogWriter struct {
	errors                     *runtimeLogTail
	visits                     chan<- siteVisit
	dnsExact, dnsSuffix, proxy map[string]struct{}
	flows                      [2048]siteFlow
	recent                     map[siteVisit]time.Time
	line                       []byte
	skipping                   bool
}

func newSiteLogWriter(c config, tail *runtimeLogTail, visits chan<- siteVisit) *siteLogWriter {
	exact, suffix, _ := parseDomainRules(c.DNSDomains)
	if c.Access != nil || c.AccessID != "" {
		suffix = append(suffix, exact...)
		exact = nil
	}
	proxy, _ := domainRules(c.ProxyDomains)
	index := func(names []string) map[string]struct{} {
		m := make(map[string]struct{}, len(names))
		for _, name := range names {
			m[name] = struct{}{}
		}
		return m
	}
	return &siteLogWriter{errors: tail, visits: visits, dnsExact: index(exact), dnsSuffix: index(suffix), proxy: index(proxy), recent: make(map[siteVisit]time.Time)}
}

func (w *siteLogWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		part, rest, complete := bytes.Cut(p, []byte{'\n'})
		p = rest
		if !w.skipping {
			if len(w.line)+len(part) > 8192 {
				w.skipping = true
			} else {
				w.line = append(w.line, part...)
			}
		}
		if !complete {
			break
		}
		if !w.skipping {
			w.handleLine(strings.TrimSuffix(string(w.line), "\r"))
		}
		clear(w.line)
		w.line = w.line[:0]
		w.skipping = false
	}
	return n, nil
}

func (w *siteLogWriter) handleLine(line string) {
	if !strings.HasPrefix(line, "INFO[") && !strings.HasPrefix(line, "DEBUG[") {
		if !isVerboseSingBoxLine(line) {
			_, _ = w.errors.Write([]byte(line + "\n"))
		}
		return
	}
	// INFO[0001] [12345 2ms] outbound/naive[vps-proxy]: outbound connection to ...
	_, rest, ok := strings.Cut(line, "] [")
	if !ok {
		return
	}
	rawID, rest, ok := strings.Cut(rest, " ")
	if !ok {
		return
	}
	id, err := strconv.ParseUint(rawID, 10, 32)
	if err != nil {
		return
	}
	_, body, ok := strings.Cut(rest, "] ")
	if !ok {
		return
	}
	source, msg, ok := strings.Cut(body, ": ")
	if !ok {
		return
	}
	f := &w.flows[id%uint64(len(w.flows))]
	if strings.HasPrefix(source, "inbound/") {
		if source != "inbound/tun[global]" && source != "inbound/http["+antigravityInbound+"]" &&
			source != "inbound/http[local-http]" && source != "inbound/socks[local-socks]" {
			return
		}
		_, dest, ok := strings.Cut(msg, "connection to ")
		if !ok {
			return
		}
		host, _, _ := net.SplitHostPort(dest)
		// The dashboard sends its own probes through the two local listeners.
		if (source == "inbound/http[local-http]" || source == "inbound/socks[local-socks]") && isSiteProbe(host) {
			*f = siteFlow{}
			return
		}
		*f = siteFlow{id: uint32(id), active: true, host: siteHost(host)}
		return
	}
	if !f.active || f.id != uint32(id) {
		return
	}
	if source == "router" {
		if name, ok := strings.CutPrefix(msg, "found fakeip domain: "); ok {
			f.host = siteHost(name)
		} else if f.host == "" && (strings.HasPrefix(msg, "sniffed protocol: ") || strings.HasPrefix(msg, "sniffed packet protocol: ")) {
			if _, name, ok := strings.Cut(msg, ", domain: "); ok {
				name, _, _ = strings.Cut(name, ", client: ")
				f.host = siteHost(name)
			}
		}
		return
	}
	if !strings.HasPrefix(source, "outbound/") || !strings.HasPrefix(msg, "outbound ") {
		return
	}
	host := f.host
	*f = siteFlow{}
	if host == "" {
		return
	}
	var via string
	switch {
	case source == "outbound/direct[smart-tcp]" || source == "outbound/http["+selfHostSNITag+"]":
		via = viaDNS
	case source == "outbound/direct[direct-private-dns]":
		via = viaDNSDirect
	case source == "outbound/naive[vps-proxy]" || source == "outbound/hysteria2["+generalUDPTag+"]" ||
		source == "outbound/hysteria2["+discordUDPTag+"]" || strings.HasPrefix(source, "outbound/hysteria2["+selfHostOutboundTag+"-"):
		via = viaProxy
		_, exact := w.dnsExact[host]
		if (exact || coveredBySuffix(host, w.dnsSuffix)) && !coveredBySuffix(host, w.proxy) {
			via = viaDNSProxy
		}
	default:
		return
	}
	w.emit(siteVisit{Host: host, Via: via}, time.Now())
}

func siteHost(host string) string {
	host = strings.TrimSuffix(host, ".")
	if !validDomainHost(host) {
		return ""
	}
	return strings.ToLower(host)
}

func isSiteProbe(host string) bool {
	if host == "stun.cloudflare.com" {
		return true
	}
	for _, target := range proxyProbeURLs {
		if strings.HasPrefix(target, "https://"+host+"/") {
			return true
		}
	}
	return false
}

func (w *siteLogWriter) emit(v siteVisit, now time.Time) {
	if now.Sub(w.recent[v]) < siteRepeatInterval {
		return
	}
	if len(w.recent) >= 512 {
		for k, last := range w.recent {
			if now.Sub(last) >= siteRepeatInterval {
				delete(w.recent, k)
			}
		}
		if len(w.recent) >= 512 {
			return
		}
	}
	select {
	case w.visits <- v:
		w.recent[v] = now
	default:
	}
}
