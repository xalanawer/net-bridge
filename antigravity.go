// SPDX-License-Identifier: GPL-3.0-or-later

package main

import "slices"

const (
	antigravityProxyPort = 53129
	antigravityInbound   = "antigravity-http"
)

var antigravityAPIHosts = []string{
	"cloudcode-pa.googleapis.com",
	"daily-cloudcode-pa.googleapis.com",
	"aicode.googleapis.com",
	"antigravity-pa.googleapis.com",
	"antigravity.googleapis.com",
	"businessaicode.googleapis.com",
	"businessaicode.us.rep.googleapis.com",
	"businessaicode.eu.rep.googleapis.com",
	"businessaicode.mtls.googleapis.com",
}

func selectedAntigravityHosts(dnsDomains, proxyDomains []string) []string {
	return selectedAntigravityHostsExactSuffix(nil, dnsDomains, proxyDomains)
}

func selectedAntigravityHostsExactSuffix(dnsExact, dnsSuffix, proxyDomains []string) []string {
	var selected []string
	for _, host := range antigravityAPIHosts {
		if slices.Contains(dnsExact, host) || matchesDomain(host, dnsSuffix) || matchesDomain(host, proxyDomains) {
			selected = append(selected, host)
		}
	}
	return selected
}

func antigravityProxyRules(inbounds, rules []map[string]any, port int, hosts []string, outbound string) ([]map[string]any, []map[string]any) {
	if port == 0 || len(hosts) == 0 {
		return inbounds, rules
	}
	inbounds = append(inbounds, map[string]any{
		"type": "http", "tag": antigravityInbound, "listen": "127.0.0.1", "listen_port": port,
	})
	// Route selected Antigravity API hosts via the encrypted outbound and let all
	// other requests fall through to standard split-routing rules (never bypassing
	// proxyDomains/dnsDomains with a catch-all direct rule).
	rules = append([]map[string]any{
		{"inbound": antigravityInbound, "domain": hosts, "action": "route", "outbound": outbound},
	}, rules...)
	return inbounds, rules
}
