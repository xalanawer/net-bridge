// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

const maxRoutesFileSize = 512 << 10

type routeFile struct {
	IPv4           string   `json:"ipv4"`
	IPv6           string   `json:"ipv6"`
	Exact          []string `json:"exact"`
	Suffix         []string `json:"suffix"`
	Exclude        []string `json:"exclude"`
	AllowedClients []string `json:"allowedClients"`
}

type routes struct {
	ip4, ip6      netip.Addr
	exact         map[string]bool
	suffix        map[string]bool
	excludeExact  map[string]bool
	excludeSuffix map[string]bool
	clients       []netip.Prefix
}

func loadRoutes(path string, privateIngress bool) (*routes, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return parseRoutes(file, privateIngress)
}

func parseRoutes(reader io.Reader, privateIngress bool) (*routes, error) {
	input := &io.LimitedReader{R: reader, N: maxRoutesFileSize + 1}
	d := json.NewDecoder(input)
	var raw routeFile
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errors.New("expected a JSON object")
	}
	fields := map[string]any{
		"ipv4": &raw.IPv4, "ipv6": &raw.IPv6, "exact": &raw.Exact,
		"suffix": &raw.Suffix, "exclude": &raw.Exclude, "allowedclients": &raw.AllowedClients,
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, err
		}
		name, ok := key.(string)
		name = strings.ToLower(name)
		dst := fields[name]
		if !ok || dst == nil {
			return nil, errors.New("unknown or duplicate routes field")
		}
		delete(fields, name)
		if err := d.Decode(dst); err != nil {
			return nil, err
		}
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') {
		return nil, errors.New("unterminated routes object")
	}
	if _, err := d.Token(); err != io.EOF || input.N == 0 {
		return nil, errors.New("expected a single JSON object")
	}

	result := &routes{
		exact: make(map[string]bool), suffix: make(map[string]bool),
		excludeExact: make(map[string]bool), excludeSuffix: make(map[string]bool),
	}
	for _, entry := range []struct {
		text string
		addr *netip.Addr
		is4  bool
	}{{raw.IPv4, &result.ip4, true}, {raw.IPv6, &result.ip6, false}} {
		if entry.text == "" {
			continue
		}
		address, err := netip.ParseAddr(entry.text)
		if err != nil || address.Is4() != entry.is4 || !publicAddress(address) {
			return nil, errors.New("advertised IP must be a public address of the matching family")
		}
		*entry.addr = address
	}
	for _, entry := range raw.AllowedClients {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid client CIDR %q", entry)
		}
		result.clients = append(result.clients, prefix.Masked())
	}
	if !privateIngress && len(result.clients) == 0 {
		return nil, errors.New("a public SNI listener requires allowedClients")
	}

	for _, field := range []struct {
		name  string
		names []string
	}{{"exact", raw.Exact}, {"suffix", raw.Suffix}, {"exclude", raw.Exclude}} {
		for _, name := range field.names {
			wildcard := field.name == "exclude" && strings.HasPrefix(name, "*.")
			host := canonicalHost(strings.TrimPrefix(name, "*."))
			if !validHost(host) || strings.HasPrefix(name, "*.") && !wildcard {
				return nil, fmt.Errorf("invalid %s domain %q", field.name, name)
			}
			switch field.name {
			case "exact":
				result.exact[host] = true
			case "suffix":
				suffix, _ := publicsuffix.PublicSuffix(host)
				if suffix == host || host == "google.com" || host == "googleapis.com" || host == "cloudflare.com" {
					return nil, fmt.Errorf("suffix is too broad: %q", name)
				}
				result.suffix[host] = true
			case "exclude":
				if wildcard {
					result.excludeSuffix[host] = true
				} else {
					result.excludeExact[host] = true
				}
			}
		}
	}
	return result, nil
}

var labelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func canonicalHost(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func validHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	var last string
	for label := range strings.SplitSeq(host, ".") {
		if !labelPattern.MatchString(label) {
			return false
		}
		last = label
	}
	for i := range len(last) {
		if last[i] >= 'a' && last[i] <= 'z' {
			return true
		}
	}
	return false
}

func (r *routes) allowedHost(name string) bool {
	host := canonicalHost(name)
	if !validHost(host) || r.excludeExact[host] {
		return false
	}
	allowed := r.exact[host]
	for rest := host; ; {
		if r.excludeSuffix[rest] {
			return false
		}
		allowed = allowed || r.suffix[rest]
		_, next, found := strings.Cut(rest, ".")
		if !found {
			return allowed
		}
		rest = next
	}
}

func (r *routes) allowedClient(address netip.Addr) bool {
	address = address.Unmap()
	if address.IsLoopback() {
		return true
	}
	for _, prefix := range r.clients {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

func publicAddress(ip netip.Addr) bool {
	if ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
		ip.Is6() && !globalIPv6.Contains(ip) {
		return false
	}
	for _, prefix := range reserved {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
