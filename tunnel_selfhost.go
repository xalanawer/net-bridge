// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"slices"
)

const selfHostDNSTag = "relay-dns"

func (c config) selfHostedTunnelConfig(probePort int, ipv6 bool, antigravityPort int, cacheFile string) ([]byte, error) {
	if c.Access == nil {
		return nil, errors.New("импортируйте ключ NetBridge заново")
	}
	relay, err := hysteriaOutbound(&c.Access.Server, selfHostOutboundTag)
	if err != nil {
		return nil, err
	}
	delete(relay, "network")
	dnsDomains, err := domainRules(c.DNSDomains)
	if err != nil {
		return nil, err
	}
	proxyDomains, err := domainRules(c.ProxyDomains)
	if err != nil {
		return nil, err
	}
	selected := pruneDomainSuffixes(append(slices.Clone(dnsDomains), proxyDomains...))
	type fields = map[string]any

	var ruleSets []fields
	hasSelected := false
	if rs := buildInlineRuleSet(ruleSetSelected, nil, selected); rs != nil {
		ruleSets = append(ruleSets, rs)
		hasSelected = true
	}

	dnsRules := []fields{
		{"domain": []string{"use-application-dns.net"}, "action": "predefined", "rcode": "NXDOMAIN"},
	}
	udpRule := func(rule fields) fields {
		rule["network"] = "udp"
		if c.UDPEnabled {
			rule["action"] = "route"
			rule["outbound"] = selfHostOutboundTag
		} else {
			rule["action"] = "reject"
			rule["no_drop"] = true
		}
		return rule
	}
	routeRules := []fields{
		{"port": 53, "action": "hijack-dns"},
		{"port": 853, "action": "reject", "no_drop": true},
		udpRule(fields{"inbound": "local-socks"}),
		{"inbound": []string{"local-http", "local-socks"}, "action": "route", "outbound": selfHostOutboundTag},
		{"ip_cidr": lanBypassCIDRs, "action": "route", "outbound": "direct"},
		{"port": []int{80, 443, 8080, 8443}, "action": "sniff", "sniffer": []string{"tls", "http", "quic"}, "timeout": "150ms"},
	}
	if hasSelected {
		dnsRules = append(dnsRules,
			fields{"rule_set": []string{ruleSetSelected}, "query_type": "A", "action": "route", "server": "selected", "rewrite_ttl": 1},
			fields{"rule_set": []string{ruleSetSelected}, "query_type": []string{"AAAA", "HTTPS", "SVCB"}, "action": "predefined", "rcode": "NOERROR"},
			fields{"rule_set": []string{ruleSetSelected}, "action": "route", "server": selfHostDNSTag},
		)
		if c.UDPEnabled && !c.HTTP3Enabled {
			routeRules = append(routeRules, fields{"rule_set": []string{ruleSetSelected}, "network": "udp", "port": 443,
				"protocol": "quic", "action": "reject", "no_drop": true})
		}
	}
	if c.UDPEnabled && hasDiscordDomain(selected) {
		routeRules = append(routeRules, udpRule(fields{"process_name": discordProcesses}))
	}
	if hasSelected {
		routeRules = append(routeRules,
			udpRule(fields{"rule_set": []string{ruleSetSelected}}),
			fields{"rule_set": []string{ruleSetSelected}, "network": "tcp", "action": "route", "outbound": selfHostOutboundTag})
	}
	if hasTelegramDomain(selected) {
		v4Networks, v6Networks := telegramSplitCIDRs()
		if len(v4Networks) > 0 {
			routeRules = append(routeRules,
				udpRule(fields{"ip_cidr": v4Networks}),
				fields{"ip_cidr": v4Networks, "network": "tcp", "action": "route", "outbound": selfHostOutboundTag})
		}
		if len(v6Networks) > 0 {
			// Self-Hosted Hysteria 2 ACL is IPv4-only; reject Telegram IPv6 locally
			// so clients fall back cleanly to tunneled IPv4 instead of failing or leaking.
			routeRules = append([]fields{{"ip_cidr": v6Networks, "action": "reject", "no_drop": true}}, routeRules...)
		}
	}
	routeRules = append(routeRules, fields{"ip_cidr": fakeIPRejectCIDRs, "action": "reject", "no_drop": true})

	inbounds := c.tunnelInbounds()
	inbounds, routeRules = antigravityProxyRules(inbounds, routeRules, antigravityPort,
		selectedAntigravityHosts(dnsDomains, proxyDomains), selfHostOutboundTag)
	finalDNS := networkDNSTag
	routes := fields{
		"auto_detect_interface":   true,
		"final":                   "direct",
		"default_domain_resolver": finalDNS,
		"rules":                   routeRules,
	}
	if len(ruleSets) > 0 {
		routes["rule_set"] = ruleSets
	}
	if probePort != 0 {
		finalDNS = selfHostDNSTag
		inbounds = []fields{{"type": "mixed", "listen": "127.0.0.1", "listen_port": probePort}}
		routes = fields{"final": selfHostOutboundTag, "default_domain_resolver": finalDNS, "rules": []fields{
			{"action": "resolve", "server": finalDNS, "strategy": "ipv4_only"},
			udpRule(fields{}),
		}}
		dnsRules = nil
	}
	doc := fields{
		"log": fields{"level": "error"}, "inbounds": inbounds,
		"dns": tunnelDNS([]fields{
			{"type": "tcp", "tag": selfHostDNSTag, "server": "127.0.0.1", "server_port": selfHostDNSPort, "detour": selfHostOutboundTag},
			{"type": "fakeip", "tag": "selected", "inet4_range": fakeIPv4},
		}, dnsRules, ipv6, finalDNS),
		"outbounds": []fields{{"type": "direct", "tag": "direct"}, relay},
		"route":     routes,
	}
	if probePort == 0 && cacheFile != "" {
		doc["experimental"] = fields{
			"cache_file": fields{"enabled": true, "path": cacheFile, "store_fakeip": true},
		}
	}
	return json.Marshal(doc)
}
