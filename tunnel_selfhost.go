// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
)

const selfHostDNSTag = "relay-dns"
const selfHostSessionCount = 3
const selfHostBackupSessionCount = 2

// Each Hysteria outbound owns an independent QUIC session on its own UDP
// socket. Some uplinks/NATs blackhole or throttle individual UDP 5-tuples,
// so running multiple candidate sessions under URLTest avoids stalling every
// multiplexed TCP stream behind a single degraded socket. When an independent
// backup VPS is configured, its candidate sessions are included for failover.
func selfHostPaths(relay map[string]any, backupRelay map[string]any) (outbounds, probes []map[string]any) {
	type fields = map[string]any
	outbounds = []fields{{"type": "direct", "tag": "direct"}}
	tags := make([]string, 0, selfHostSessionCount+selfHostBackupSessionCount)
	for i := range selfHostSessionCount {
		tag := selfHostOutboundTag + "-" + strconv.Itoa(i+1)
		path := maps.Clone(relay)
		path["tag"] = tag
		// URLTest publishes results as a batch. Bound only authentication of
		// parallel candidates so a silent socket cannot hold a healthy sibling
		// behind the default 15 s handshake. Established streams are unaffected.
		tls := maps.Clone(relay["tls"].(fields))
		tls["handshake_timeout"] = "3s"
		path["tls"] = tls
		outbounds = append(outbounds, path)
		tags = append(tags, tag)
		// Diagnostic clients can bind a specific loopback source to measure
		// each session. Static references also keep proven QUIC sessions open
		// in sing-box 1.14's ReferenceManager while URLTest awaits siblings.
		probes = append(probes, fields{
			"inbound": "local-http", "network": "tcp",
			"source_ip_cidr": "127.0.0." + strconv.Itoa(i+2) + "/32",
			"action":         "route", "outbound": tag,
		})
	}
	if backupRelay != nil {
		for i := range selfHostBackupSessionCount {
			tag := selfHostOutboundTag + "-backup-" + strconv.Itoa(i+1)
			path := maps.Clone(backupRelay)
			path["tag"] = tag
			tls := maps.Clone(backupRelay["tls"].(fields))
			tls["handshake_timeout"] = "3s"
			path["tls"] = tls
			outbounds = append(outbounds, path)
			tags = append(tags, tag)
		}
	}
	return append(outbounds, fields{
		"type": "urltest", "tag": selfHostOutboundTag, "outbounds": tags,
		"url": connectivityCheckURL, "interval": "90s", "tolerance": 15,
		"interrupt_exist_connections": false,
	}), probes
}

func (c config) selfHostedTunnelConfig(probePort int, ipv6 bool, antigravityPort int, cacheFile string) ([]byte, error) {
	if c.Access == nil {
		return nil, errors.New("импортируйте ключ NetBridge заново")
	}
	relay, err := c.relayOutbound(&c.Access.Server, selfHostOutboundTag)
	if err != nil {
		return nil, err
	}
	// Enforce owner-assigned guest bandwidth ceilings when present in the key.
	if c.Access.MaxUpMbps > 0 {
		if cur, ok := relay["up_mbps"].(int); !ok || cur > c.Access.MaxUpMbps {
			relay["up_mbps"] = c.Access.MaxUpMbps
		}
	}
	if c.Access.MaxDownMbps > 0 {
		if cur, ok := relay["down_mbps"].(int); !ok || cur > c.Access.MaxDownMbps {
			relay["down_mbps"] = c.Access.MaxDownMbps
		}
	}
	delete(relay, "network")
	var (
		outbounds []map[string]any
		pathRules []map[string]any
	)
	if probePort != 0 {
		// Setup/key probes test a single direct relay with a bounded QUIC
		// handshake so verifyProxy can retry quickly on a fresh UDP socket.
		tls := maps.Clone(relay["tls"].(map[string]any))
		tls["handshake_timeout"] = "5s"
		relay["tls"] = tls
		outbounds = []map[string]any{{"type": "direct", "tag": "direct"}, relay}
	} else {
		var backupRelay map[string]any
		if c.BackupAccess != nil && (c.BackupAccess.Server.Server != c.Access.Server.Server || c.BackupAccess.Server.Port != c.Access.Server.Port) {
			if b, bErr := c.relayOutbound(&c.BackupAccess.Server, selfHostOutboundTag+"-backup"); bErr == nil {
				if c.BackupAccess.MaxUpMbps > 0 {
					if cur, ok := b["up_mbps"].(int); !ok || cur > c.BackupAccess.MaxUpMbps {
						b["up_mbps"] = c.BackupAccess.MaxUpMbps
					}
				}
				if c.BackupAccess.MaxDownMbps > 0 {
					if cur, ok := b["down_mbps"].(int); !ok || cur > c.BackupAccess.MaxDownMbps {
						b["down_mbps"] = c.BackupAccess.MaxDownMbps
					}
				}
				delete(b, "network")
				backupRelay = b
			}
		}
		outbounds, pathRules = selfHostPaths(relay, backupRelay)
	}
	customProcesses, customCIDRs, err := c.validatedCustomRoutes()
	if err != nil {
		return nil, err
	}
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

	var splitRules []fields
	if probePort == 0 && c.sniRelay != nil && len(dnsDomains) > 0 {
		sni, err := sniOutbound(c.sniRelay)
		if err != nil {
			return nil, err
		}
		outbounds = append(outbounds, sni)
		ruleSets = append(ruleSets, buildInlineRuleSet(ruleSetDNS, nil, dnsDomains))
		if len(proxyDomains) > 0 {
			ruleSets = append(ruleSets, buildInlineRuleSet(ruleSetProxy, nil, proxyDomains))
		}
		splitRules = splitSNIRules(len(proxyDomains) > 0, c.UDPEnabled && c.HTTP3Enabled)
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
	}
	routeRules = append(routeRules, pathRules...)
	routeRules = append(routeRules,
		udpRule(fields{"inbound": "local-socks"}),
		fields{"inbound": []string{"local-http", "local-socks"}, "action": "route", "outbound": selfHostOutboundTag},
		fields{"ip_cidr": lanBypassCIDRs, "action": "route", "outbound": "direct"},
	)
	if hasSelected {
		routeRules = append(routeRules, splitRules...)
		// Fast-path FakeIP-resolved TCP and disabled-HTTP/3 UDP/443 before sniff
		// so proxied TCP dials immediately on SYN and FakeIP QUIC rejects on the
		// first packet without waiting for fragmented PQ ClientHello reassembly.
		routeRules = append(routeRules,
			fields{"rule_set": []string{ruleSetSelected}, "network": "tcp", "action": "route", "outbound": selfHostOutboundTag})
		if c.UDPEnabled && !c.HTTP3Enabled {
			routeRules = append(routeRules,
				fields{"rule_set": []string{ruleSetSelected}, "network": "udp", "port": 443, "action": "reject", "no_drop": true})
		}
	}
	routeRules = append(routeRules, fields{"ip_cidr": fakeIPRejectCIDRs, "action": "reject", "no_drop": true}, c.sniffRule())
	routeRules = append(routeRules, splitRules...)
	if hasSelected {
		dnsRules = append(dnsRules,
			fields{"rule_set": []string{ruleSetSelected}, "query_type": "A", "action": "route", "server": "selected", "rewrite_ttl": 60},
			fields{"rule_set": []string{ruleSetSelected}, "query_type": []string{"AAAA", "HTTPS", "SVCB"}, "action": "predefined", "rcode": "NOERROR"},
			fields{"rule_set": []string{ruleSetSelected}, "action": "route", "server": selfHostDNSTag},
		)
		if c.UDPEnabled && !c.HTTP3Enabled {
			// Reject UDP/443 for selected domains regardless of QUIC sniffing so ECH/unrecognized QUIC falls back to TCP/443.
			routeRules = append(routeRules, fields{"rule_set": []string{ruleSetSelected}, "network": "udp", "port": 443,
				"action": "reject", "no_drop": true})
		}
	}
	if !c.DisableDiscordProcess && c.UDPEnabled && hasDiscordDomain(selected) {
		routeRules = append(routeRules, udpRule(fields{"process_name": discordProcesses}))
	}
	if len(customProcesses) > 0 {
		routeRules = append(routeRules,
			udpRule(fields{"process_name": customProcesses}),
			fields{"process_name": customProcesses, "network": "tcp", "action": "route", "outbound": selfHostOutboundTag})
	}
	if len(customCIDRs) > 0 {
		routeRules = append(routeRules,
			udpRule(fields{"ip_cidr": customCIDRs}),
			fields{"ip_cidr": customCIDRs, "network": "tcp", "action": "route", "outbound": selfHostOutboundTag})
	}
	if hasSelected {
		routeRules = append(routeRules,
			udpRule(fields{"rule_set": []string{ruleSetSelected}}),
			fields{"rule_set": []string{ruleSetSelected}, "network": "tcp", "action": "route", "outbound": selfHostOutboundTag})
		if c.StrictSelected {
			routeRules = append(routeRules, fields{"rule_set": []string{ruleSetSelected}, "action": "reject", "no_drop": true})
		}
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
		if c.localSecret != "" {
			inbounds[0]["users"] = []map[string]string{{"username": "netbridge", "password": c.localSecret}}
		}
		routes = fields{"final": selfHostOutboundTag, "default_domain_resolver": finalDNS, "rules": []fields{
			{"action": "resolve", "server": finalDNS, "strategy": "ipv4_only"},
			udpRule(fields{}),
		}}
		dnsRules = nil
	}
	doc := fields{
		"log": fields{"level": c.engineLogLevel(probePort)}, "inbounds": inbounds,
		"dns": tunnelDNS([]fields{
			{"type": "tcp", "tag": selfHostDNSTag, "server": "127.0.0.1", "server_port": selfHostDNSPort, "detour": selfHostOutboundTag},
			{"type": "fakeip", "tag": "selected", "inet4_range": c.pool4()},
		}, dnsRules, ipv6, finalDNS),
		"outbounds": outbounds,
		"route":     routes,
	}
	if probePort == 0 && cacheFile != "" {
		// Keep FakeIP in RAM (store_fakeip=false) to avoid synchronous bbolt fsync
		// (~12 ms serialized NTFS stall) on every new subdomain resolution.
		doc["experimental"] = fields{
			"cache_file": fields{"enabled": true, "path": cacheFile, "store_fakeip": false},
		}
	}
	return json.Marshal(doc)
}
