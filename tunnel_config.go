// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var routeProcessPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$`)

const tunnelName = "NetBridge"
const tunnelAddress = "172.29.164.1"
const tunnelAddressIPv6 = "fd7a:746e:164::1"
const tunnelResolver = "172.29.164.2"

// 1380 satisfies IPv6's minimum MTU (>= 1280) and fits inside 1480-MTU PPPoE
// ISP paths after Hysteria 2 QUIC encapsulation (~80-90 bytes) without UDP
// fragmentation, while raising Wintun TCP MSS from 1240 to 1340 bytes (+8%).
const tunnelMTU = 1380
const fakeIPv4 = "198.18.0.0/15"
const fakeIPv6 = "2001:2::/48"
const generalUDPTag = "vps-udp"
const discordUDPTag = "discord-udp"
const networkDNSTag = "network-dns"

const (
	ruleSetProxy    = "proxy-domains"
	ruleSetDNS      = "dns-domains"
	ruleSetFake     = "fake-domains"
	ruleSetSelected = "selected-domains"
)

var lanBypassCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"224.0.0.0/4",
	"255.255.255.255/32",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
}

var fakeIPRejectCIDRs = []string{fakeIPv4, fakeIPv6}

var telegramApexDomains = []string{"telegram.org", "t.me", "telegram.me", "telegram.dog"}
var discordApexDomains = []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"}

func hasAnyApex(apexes, exact, suffix []string) bool {
	for _, apex := range apexes {
		if slices.Contains(exact, apex) || matchesDomain(apex, suffix) {
			return true
		}
	}
	return false
}

func hasTelegramDomain(domains []string) bool {
	return hasAnyApex(telegramApexDomains, nil, domains)
}

func hasTelegramDomainExactSuffix(exact, suffix []string) bool {
	return hasAnyApex(telegramApexDomains, exact, suffix)
}

func hasDiscordDomain(domains []string) bool {
	return hasAnyApex(discordApexDomains, nil, domains)
}

func hasDiscordDomainExactSuffix(exact, suffix []string) bool {
	return hasAnyApex(discordApexDomains, exact, suffix)
}

func telegramSplitCIDRs() (v4, v6 []string) {
	for _, cidr := range strings.Fields(telegramNetworks) {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		if prefix.Addr().Is4() {
			v4 = append(v4, cidr)
		} else {
			v6 = append(v6, cidr)
		}
	}
	return v4, v6
}

func buildInlineRuleSet(tag string, exact, suffix []string) map[string]any {
	prunedSuffix := pruneDomainSuffixes(suffix)
	prunedExact := pruneExactAgainstSuffixes(exact, prunedSuffix)
	if len(prunedExact) == 0 && len(prunedSuffix) == 0 {
		return nil
	}
	rule := map[string]any{}
	if len(prunedExact) > 0 {
		rule["domain"] = prunedExact
	}
	if len(prunedSuffix) > 0 {
		rule["domain_suffix"] = prunedSuffix
	}
	return map[string]any{
		"type":  "inline",
		"tag":   tag,
		"rules": []map[string]any{rule},
	}
}

func (c config) tunnelConfig(probePort int, ipv6 bool) ([]byte, error) {
	return c.tunnelConfigWithOptions(probePort, ipv6, 0, "")
}

func (c config) tunnelConfigWithAntigravity(probePort int, ipv6 bool, antigravityPort int) ([]byte, error) {
	return c.tunnelConfigWithOptions(probePort, ipv6, antigravityPort, "")
}

func (c config) tunnelConfigWithOptions(probePort int, ipv6 bool, antigravityPort int, cacheFile string) ([]byte, error) {
	if c.MTU != 0 && (c.MTU < 1280 || c.MTU > 1500) {
		return nil, errors.New("MTU должен быть от 1280 до 1500")
	}
	if c.SniffTimeoutMS < 0 || c.SniffTimeoutMS > 1000 || len(c.ExtraSniffPorts) > 32 {
		return nil, errors.New("неверные настройки распознавания протокола")
	}
	for _, port := range c.ExtraSniffPorts {
		if port < 1 || port > 65535 {
			return nil, errors.New("неверный порт распознавания")
		}
	}
	if len(c.AllowedTCPPorts) > 64 {
		return nil, errors.New("слишком много разрешённых TCP-портов")
	}
	for _, port := range c.AllowedTCPPorts {
		if port < 1 || port > 65535 {
			return nil, errors.New("неверный разрешённый TCP-порт")
		}
	}
	customProcesses, customCIDRs, err := c.validatedCustomRoutes()
	if err != nil {
		return nil, err
	}
	if c.UpMbps < 0 || c.DownMbps < 0 || c.UpMbps > 100000 || c.DownMbps > 100000 {
		return nil, errors.New("неверный лимит скорости Hysteria")
	}
	if c.LockLocalProxy {
		antigravityPort = 0
	}
	if probePort == 0 {
		if c.HTTPPort < 1024 || c.HTTPPort > 65535 || c.SOCKSPort < 1024 || c.SOCKSPort > 65535 {
			return nil, errors.New("укажите порты HTTP и SOCKS5 от 1024 до 65535")
		}
		if c.HTTPPort == c.SOCKSPort {
			return nil, errors.New("HTTP и SOCKS5 используют один порт")
		}
		if antigravityPort != 0 && (antigravityPort == c.HTTPPort || antigravityPort == c.SOCKSPort) {
			antigravityPort = 0
		}
	}
	if c.AccessID != "" || c.Access != nil {
		return c.selfHostedTunnelConfig(probePort, ipv6, antigravityPort, cacheFile)
	}
	proxyDomains, err := domainRules(c.ProxyDomains)
	if err != nil {
		return nil, errors.New("список Proxy: " + err.Error())
	}
	dnsExact, dnsSuffix, err := parseDomainRules(c.DNSDomains)
	if err != nil {
		return nil, errors.New("список DNS: " + err.Error())
	}
	antigravityHosts := selectedAntigravityHostsExactSuffix(dnsExact, dnsSuffix, proxyDomains)
	doh, err := parseDoH(c.DoH)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(c.DoHIP))
	if err != nil || !isPublicUnicastIP(ip) {
		return nil, errors.New("укажите фиксированный публичный IP вашего DoH-сервера")
	}
	proxy, err := url.Parse(c.HTTPSProxy)
	if err != nil || proxy.Scheme != "https" || proxy.Hostname() == "" || proxy.User == nil ||
		(proxy.Path != "" && proxy.Path != "/") || proxy.RawQuery != "" || proxy.Fragment != "" {
		return nil, errors.New("для глобального режима нужен защищённый HTTPS-профиль NaïveProxy")
	}
	password, ok := proxy.User.Password()
	if !ok || password == "" || proxy.User.Username() == "" {
		return nil, errors.New("в HTTPS-профиле отсутствуют данные доступа")
	}
	dohPort, err := httpsPort(doh)
	if err != nil {
		return nil, err
	}
	proxyPort, err := httpsPort(proxy)
	if err != nil {
		return nil, err
	}
	proxyHost := proxy.Hostname()
	proxyPinned := false
	if strings.EqualFold(proxyHost, doh.Hostname()) {
		proxyHost = ip.String()
		proxyPinned = true
	} else if addr, parseErr := netip.ParseAddr(proxyHost); parseErr == nil {
		if !isPublicUnicastIP(addr) {
			return nil, errors.New("укажите публичный IP для HTTPS-прокси")
		}
		proxyPinned = true
	}

	type fields = map[string]any
	var udpOutbound, discordOutbound fields
	if c.UDPEnabled {
		udpOutbound, err = c.relayOutbound(c.UDP, generalUDPTag)
		if err != nil {
			return nil, err
		}
		if c.DiscordUDP != nil {
			discordOutbound, err = c.relayOutbound(c.DiscordUDP, discordUDPTag)
			if err != nil {
				return nil, fmt.Errorf("профиль UDP Discord: %w", err)
			}
		}
	}
	dohPath := doh.EscapedPath()
	if dohPath == "" {
		dohPath = "/dns-query"
	}

	var ruleSets []fields
	hasProxy := false
	if rs := buildInlineRuleSet(ruleSetProxy, nil, proxyDomains); rs != nil {
		ruleSets = append(ruleSets, rs)
		hasProxy = true
	}
	hasDNS := false
	if rs := buildInlineRuleSet(ruleSetDNS, dnsExact, dnsSuffix); rs != nil {
		ruleSets = append(ruleSets, rs)
		hasDNS = true
	}
	fakeExact := append(slices.Clone(dnsExact), antigravityHosts...)
	fakeSuffix := append(slices.Clone(proxyDomains), dnsSuffix...)
	hasFake := false
	if rs := buildInlineRuleSet(ruleSetFake, fakeExact, fakeSuffix); rs != nil {
		ruleSets = append(ruleSets, rs)
		hasFake = true
	}

	fakeTypes := []string{"A"}
	suppressedTypes := []string{"AAAA", "HTTPS", "SVCB"}
	if ipv6 {
		fakeTypes = append(fakeTypes, "AAAA")
		suppressedTypes = []string{"HTTPS", "SVCB"}
	}
	dnsRules := []fields{
		{"domain": []string{"use-application-dns.net"}, "action": "predefined", "rcode": "NXDOMAIN"},
	}
	if hasFake {
		dnsRules = append(dnsRules,
			fields{"rule_set": []string{ruleSetFake}, "query_type": fakeTypes, "action": "route", "server": "selected", "rewrite_ttl": 60},
			fields{"rule_set": []string{ruleSetFake}, "query_type": suppressedTypes, "action": "predefined", "rcode": "NOERROR"},
		)
	}
	if hasDNS {
		dnsRules = append(dnsRules, fields{"rule_set": []string{ruleSetDNS}, "action": "route", "server": "smart"})
	}
	if hasProxy {
		// Prevent non-A/AAAA queries (e.g. TXT, SRV) for proxy domains from leaking to network-dns.
		dnsRules = append(dnsRules, fields{"rule_set": []string{ruleSetProxy}, "action": "route", "server": "smart"})
	}

	udpRule := func(rule fields) fields {
		rule["network"] = "udp"
		if udpOutbound != nil {
			rule["action"] = "route"
			rule["outbound"] = generalUDPTag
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
		{"inbound": []string{"local-http", "local-socks"}, "action": "route", "outbound": "vps-proxy"},
		{"ip_cidr": lanBypassCIDRs, "action": "route", "outbound": "direct"},
	}
	// Fast-path FakeIP-resolved TCP before sniff so proxied TCP dials immediately on SYN
	// without buffering ClientHello; DoH-bypassed raw-IP TCP falls through to sniff below.
	if len(antigravityHosts) != 0 {
		routeRules = append(routeRules, fields{
			"domain": antigravityHosts, "network": "tcp", "action": "route", "outbound": "vps-proxy",
		})
	}
	if hasProxy {
		proxyTCP := fields{
			"rule_set": []string{ruleSetProxy}, "network": "tcp", "action": "route", "outbound": "vps-proxy",
		}
		routeRules = append(routeRules, proxyTCP)
	}
	if hasDNS {
		routeRules = append(routeRules, fields{
			"rule_set": []string{ruleSetDNS}, "network": "tcp", "port": 443, "action": "route", "outbound": "smart-tcp", "override_address": ip.String(),
		})
	}
	if udpOutbound != nil && !c.HTTP3Enabled && hasFake {
		// Fast-path FakeIP UDP/443 reject before sniff so Chrome/Edge PQ QUIC
		// falls back immediately to TCP/443 without fragmented-packet sniff stalls.
		routeRules = append(routeRules, fields{"rule_set": []string{ruleSetFake}, "network": "udp", "port": 443,
			"action": "reject", "no_drop": true})
	}
	routeRules = append(routeRules, fields{"ip_cidr": fakeIPRejectCIDRs, "action": "reject", "no_drop": true}, c.sniffRule())
	if udpOutbound != nil && !c.HTTP3Enabled && hasFake {
		// Reject UDP/443 for selected domains regardless of QUIC sniffing outcome
		// (including ECH/unrecognized QUIC) so browsers fall back to TCP/443 promptly
		// while keeping other UDP protocols (Discord voice, STUN, games) on Hysteria.
		routeRules = append(routeRules, fields{"rule_set": []string{ruleSetFake}, "network": "udp", "port": 443,
			"action": "reject", "no_drop": true})
	}
	allSuffix := append(slices.Clone(proxyDomains), dnsSuffix...)
	if !c.DisableDiscordProcess && udpOutbound != nil && hasDiscordDomainExactSuffix(dnsExact, allSuffix) {
		discordRoute := generalUDPTag
		if discordOutbound != nil {
			discordRoute = discordUDPTag
		}
		discord := fields{"process_name": discordProcesses, "network": "udp", "action": "route", "outbound": discordRoute}
		if discordOutbound != nil {
			discord["port"] = []int{443, 3478}
			discord["port_range"] = []string{"50000:65535"}
		}
		routeRules = append(routeRules, discord)
		if discordOutbound != nil {
			routeRules = append(routeRules, udpRule(fields{"process_name": discordProcesses}))
		}
	}
	if len(antigravityHosts) != 0 {
		routeRules = append(routeRules, fields{
			"domain": antigravityHosts, "network": "tcp", "action": "route", "outbound": "vps-proxy",
		})
	}
	if hasProxy {
		proxyTCP := fields{"rule_set": []string{ruleSetProxy}, "network": "tcp", "action": "route", "outbound": "vps-proxy"}
		routeRules = append(routeRules,
			udpRule(fields{"rule_set": []string{ruleSetProxy}}),
			proxyTCP)

	}
	if len(customProcesses) > 0 {
		routeRules = append(routeRules,
			udpRule(fields{"process_name": customProcesses}),
			fields{"process_name": customProcesses, "network": "tcp", "action": "route", "outbound": "vps-proxy"})
	}
	if len(customCIDRs) > 0 {
		routeRules = append(routeRules,
			udpRule(fields{"ip_cidr": customCIDRs}),
			fields{"ip_cidr": customCIDRs, "network": "tcp", "action": "route", "outbound": "vps-proxy"})
	}
	if hasDNS {
		otherTCP := fields{"rule_set": []string{ruleSetDNS}, "network": "tcp", "action": "route", "outbound": "direct-private-dns"}
		if c.StrictSelected {
			otherTCP = fields{"rule_set": []string{ruleSetDNS}, "network": "tcp", "action": "reject", "no_drop": true}
		}
		// Pin both FakeIP and sniffed 443 flows to the TLS ingress. A domain
		// resolver alone cannot redirect numeric destinations. Other TCP
		// ports use direct egress with the VPS's non-rewriting DoH endpoint.
		routeRules = append(routeRules,
			udpRule(fields{"rule_set": []string{ruleSetDNS}}),
			fields{"rule_set": []string{ruleSetDNS}, "network": "tcp", "port": 443, "action": "route", "outbound": "smart-tcp", "override_address": ip.String()},
			otherTCP)
	}
	if c.StrictSelected && hasFake {
		// Fail-closed catch-all for any remaining protocol on selected domains.
		routeRules = append(routeRules, fields{"rule_set": []string{ruleSetFake}, "action": "reject", "no_drop": true})
	}
	if hasTelegramDomainExactSuffix(dnsExact, allSuffix) {
		v4Networks, v6Networks := telegramSplitCIDRs()
		if len(v4Networks) > 0 {
			routeRules = append(routeRules,
				udpRule(fields{"ip_cidr": v4Networks}),
				fields{"ip_cidr": v4Networks, "action": "route", "outbound": "vps-proxy"})
		}
		if len(v6Networks) > 0 && ip.Is4() {
			routeRules = append([]fields{{"ip_cidr": v6Networks, "action": "reject", "no_drop": true}}, routeRules...)
		} else if len(v6Networks) > 0 {
			routeRules = append(routeRules,
				udpRule(fields{"ip_cidr": v6Networks}),
				fields{"ip_cidr": v6Networks, "action": "route", "outbound": "vps-proxy"})
		}
	}

	inbounds := c.tunnelInbounds()
	inbounds, routeRules = antigravityProxyRules(inbounds, routeRules, antigravityPort, antigravityHosts, "vps-proxy")
	if len(c.AllowedTCPPorts) > 0 {
		// An explicit Naive allowlist must not make a proxy destination fall
		// through to direct. Apply it to both sides of sniff and local proxies.
		limited := make([]fields, 0, len(routeRules))
		for _, rule := range routeRules {
			if rule["outbound"] != "vps-proxy" {
				limited = append(limited, rule)
				continue
			}
			deny := maps.Clone(rule)
			delete(deny, "outbound")
			deny["network"], deny["action"], deny["no_drop"] = "tcp", "reject", true
			rule["network"], rule["port"] = "tcp", c.AllowedTCPPorts
			limited = append(limited, rule, deny)
		}
		routeRules = limited
	}
	route := fields{
		"auto_detect_interface":   true,
		"final":                   "direct",
		"default_domain_resolver": networkDNSTag,
		"rules":                   routeRules,
	}
	if len(ruleSets) > 0 {
		route["rule_set"] = ruleSets
	}
	if probePort != 0 {
		inbounds = []fields{{"type": "mixed", "listen": "127.0.0.1", "listen_port": probePort}}
		route = fields{"final": "vps-proxy", "default_domain_resolver": networkDNSTag}
		if udpOutbound != nil {
			route["rules"] = []fields{udpRule(fields{})}
		}
		dnsRules = nil
	}
	proxyOutbound := fields{
		"type": "naive", "tag": "vps-proxy", "server": proxyHost, "server_port": proxyPort,
		"username": proxy.User.Username(), "password": password,
		"tls": fields{"enabled": true, "server_name": proxy.Hostname()},
	}
	if !proxyPinned {
		proxyOutbound["domain_resolver"] = "smart"
	}
	outbounds := []fields{
		{"type": "direct", "tag": "direct"},
		proxyOutbound,
		{"type": "direct", "tag": "smart-tcp", "domain_resolver": "smart"},
		{"type": "direct", "tag": "direct-private-dns", "domain_resolver": "private-dns"},
	}
	if udpOutbound != nil {
		outbounds = append(outbounds, udpOutbound)
	}
	if discordOutbound != nil {
		outbounds = append(outbounds, discordOutbound)
	}
	doc := fields{
		"log":      fields{"level": c.engineLogLevel(probePort)},
		"inbounds": inbounds,
		"dns": tunnelDNS([]fields{
			{"type": "https", "tag": "smart", "server": ip.String(), "server_port": dohPort,
				"path": dohPath, "tls": fields{"enabled": true, "server_name": doh.Hostname()}},
			{"type": "https", "tag": "private-dns", "server": ip.String(), "server_port": dohPort,
				"path": strings.TrimSuffix(dohPath, "/") + "/plain", "tls": fields{"enabled": true, "server_name": doh.Hostname()}},
			{"type": "fakeip", "tag": "selected", "inet4_range": c.pool4(), "inet6_range": c.pool6()},
		}, dnsRules, ipv6, networkDNSTag),
		"outbounds": outbounds,
		"route":     route,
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

func tunnelDNS(servers, rules []map[string]any, ipv6 bool, final string) map[string]any {
	type fields = map[string]any
	options := fields{"final": final}
	if !ipv6 {
		// Also apply IPv4-only resolution to internal lookups and to IP hints in HTTPS records.
		options["strategy"] = "ipv4_only"
	}
	if final == networkDNSTag {
		// sing-box selects the Windows network adapter's plain DNS servers, excluding its own TUN.
		servers = append(servers, fields{"type": "local", "tag": networkDNSTag, "prefer_go": true})
	}
	options["servers"], options["rules"] = servers, rules
	return options
}

var discordProcesses = []string{"Discord.exe", "DiscordSystemHelper.exe", "DiscordPTB.exe", "DiscordCanary.exe"}

func (c config) engineLogLevel(probePort int) string {
	if c.logRoutes && probePort == 0 {
		return "debug"
	}
	return "error"
}

func (c config) tunnelInbounds() []map[string]any {
	// Always attach both IPv4 and ULA IPv6 addresses to the TUN adapter so
	// auto_route + strict_route + dns_mode:hijack consistently capture IPv6
	// router DNS (fe80::/fc00::) and survive Wi-Fi/tether switches without leaks.
	addresses := []string{tunnelAddress + "/30", tunnelAddressIPv6 + "/126"}
	mtu := c.MTU
	if mtu == 0 {
		mtu = tunnelMTU
	}
	inbounds := []map[string]any{
		{"type": "http", "tag": "local-http", "listen": "127.0.0.1", "listen_port": c.HTTPPort},
		{"type": "socks", "tag": "local-socks", "listen": "127.0.0.1", "listen_port": c.SOCKSPort},
		{
			"type": "tun", "tag": "global", "interface_name": tunnelName,
			"address": addresses, "mtu": mtu, "stack": "mixed",
			"auto_route": true, "strict_route": true, "dns_mode": "hijack",
		},
	}
	if c.LockLocalProxy {
		secret := c.localSecret
		if secret == "" {
			secret = newAccessID()
		}
		for _, inbound := range inbounds[:2] {
			inbound["users"] = []map[string]string{{"username": "netbridge", "password": secret}}
		}
	}
	return inbounds
}

var errCertificateExpired = errors.New("срок действия сертификата Hysteria 2 истёк")

func parseHysteriaCertificate(pemText, serverName string) (*x509.Certificate, string, error) {
	block, rest := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, "", errors.New("в профиле Hysteria 2 отсутствует сертификат")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", errors.New("в профиле Hysteria 2 допускается только один сертификат")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.VerifyHostname(serverName) != nil {
		return nil, "", errors.New("сертификат Hysteria 2 не соответствует имени сервера")
	}
	now := time.Now()
	if now.Before(cert.NotBefore) {
		return nil, "", errors.New("сертификат Hysteria 2 ещё не действует")
	}
	if now.After(cert.NotAfter) {
		return cert, "", errCertificateExpired
	}
	cleanPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	return cert, cleanPEM, nil
}

func hysteriaOutbound(profile *hysteriaProfile, tag string) (map[string]any, error) {
	if profile == nil || profile.Password == "" {
		return nil, errors.New("защищённый профиль Hysteria 2 отсутствует")
	}
	server, err := netip.ParseAddr(strings.TrimSpace(profile.Server))
	if err != nil || !isPublicUnicastIP(server) || profile.Port < 1 || profile.Port > 65535 {
		return nil, errors.New("неверный адрес сервера Hysteria 2")
	}
	_, cleanPEM, err := parseHysteriaCertificate(profile.Certificate, profile.ServerName)
	if err != nil {
		return nil, err
	}
	// Enable Hysteria 2 Brutal congestion control with generous ceilings so
	// fast broadband links aren't artificially capped while real-time UDP
	// uploads (e.g. Discord screen sharing) resist moderate packet loss.
	return map[string]any{"type": "hysteria2", "tag": tag, "server": server.String(),
		"server_port": profile.Port, "network": "udp", "password": profile.Password,
		"up_mbps": 100, "down_mbps": 300,
		"tls": map[string]any{"enabled": true, "server_name": profile.ServerName, "certificate": cleanPEM}}, nil
}

func httpsPort(u *url.URL) (int, error) {
	if u.Port() == "" {
		return 443, nil
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("недопустимый порт HTTPS")
	}
	return port, nil
}

func (c config) pool4() string {
	if c.fakePool4 != "" {
		return c.fakePool4
	}
	return fakeIPv4
}
func (c config) pool6() string {
	if c.fakePool6 != "" {
		return c.fakePool6
	}
	return fakeIPv6
}
func (c config) sniffRule() map[string]any {
	ms := c.SniffTimeoutMS
	if ms == 0 {
		ms = 100
	}
	return map[string]any{"port": append([]int{80, 443, 8080, 8443}, c.ExtraSniffPorts...), "action": "sniff", "sniffer": []string{"tls", "http", "quic"}, "timeout": strconv.Itoa(ms) + "ms"}
}
func isPublicRoutePrefix(p netip.Prefix) bool {
	if p.Bits() < 8 || !isPublicUnicastIP(p.Addr()) {
		return false
	}
	blocks := reservedIPv4Blocks
	if p.Addr().Is6() {
		blocks = reservedIPv6Blocks
	}
	for _, block := range blocks {
		if p.Overlaps(block) {
			return false
		}
	}
	for _, raw := range lanBypassCIDRs {
		if p.Overlaps(netip.MustParsePrefix(raw)) {
			return false
		}
	}
	return true
}

func (c config) validatedCustomRoutes() (processes, cidrs []string, err error) {
	if len(c.RouteProcesses) > 32 {
		return nil, nil, errors.New("слишком много правил процессов")
	}
	if len(c.RouteCIDRs) > 64 {
		return nil, nil, errors.New("слишком много правил подсетей CIDR")
	}
	seenProc := make(map[string]struct{}, len(c.RouteProcesses))
	for _, raw := range c.RouteProcesses {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if !routeProcessPattern.MatchString(p) {
			return nil, nil, errors.New("некорректное имя процесса в правилах маршрутизации")
		}
		low := strings.ToLower(p)
		if _, dup := seenProc[low]; dup {
			continue
		}
		seenProc[low] = struct{}{}
		processes = append(processes, p)
	}
	seenCIDR := make(map[string]struct{}, len(c.RouteCIDRs))
	for _, raw := range c.RouteCIDRs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		pfx, parseErr := netip.ParsePrefix(s)
		if parseErr != nil {
			addr, addrErr := netip.ParseAddr(s)
			if addrErr != nil || !isPublicUnicastIP(addr) {
				return nil, nil, errors.New("некорректный публичный IP/CIDR в правилах маршрутизации")
			}
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		} else {
			pfx = pfx.Masked()
			if !isPublicRoutePrefix(pfx) {
				return nil, nil, errors.New("подсеть в правилах маршрутизации должна быть публичной (/8 и уже)")
			}
		}
		canon := pfx.String()
		if _, dup := seenCIDR[canon]; dup {
			continue
		}
		seenCIDR[canon] = struct{}{}
		cidrs = append(cidrs, canon)
	}
	return processes, cidrs, nil
}

func (c config) relayOutbound(profile *hysteriaProfile, tag string) (map[string]any, error) {
	out, err := hysteriaOutbound(profile, tag)
	if err != nil {
		return nil, err
	}
	if c.UpMbps > 0 {
		out["up_mbps"] = c.UpMbps
	}
	if c.DownMbps > 0 {
		out["down_mbps"] = c.DownMbps
	}
	return out, nil
}
