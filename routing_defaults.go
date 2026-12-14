// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
)

//go:embed server/smartdns/routes.example.json
var dnsPreset []byte

//go:embed proxy_domains.txt
var proxyPreset string

//go:embed domain_services.txt
var domainServices string

//go:embed telegram_networks.txt
var telegramNetworks string

func defaultDNSDomains() (string, error) {
	var domains struct {
		Exact  []string `json:"exact"`
		Suffix []string `json:"suffix"`
	}
	if err := json.Unmarshal(dnsPreset, &domains); err != nil {
		return "", err
	}
	for _, suffix := range domains.Suffix {
		domains.Exact = append(domains.Exact, "*."+suffix)
	}
	return strings.Join(domains.Exact, "\n"), nil
}

func matchesDomain(host string, rules []string) bool {
	for _, rule := range rules {
		if host == rule || strings.HasSuffix(host, "."+rule) {
			return true
		}
	}
	return false
}

func coveredBySuffix(host string, suffixes map[string]struct{}) bool {
	for {
		if _, ok := suffixes[host]; ok {
			return true
		}
		_, next, found := strings.Cut(host, ".")
		if !found {
			return false
		}
		host = next
	}
}

// pruneDomainSuffixes removes duplicate domains and subdomains already covered by
// an ancestor suffix so sing-box compiles minimal, compact matchers.
func pruneDomainSuffixes(domains []string) []string {
	if len(domains) <= 1 {
		return slices.Clone(domains)
	}
	set := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		if d != "" {
			set[d] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	seen := make(map[string]struct{}, len(set))
	for _, d := range domains {
		if d == "" {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		if _, parent, found := strings.Cut(d, "."); !found || !coveredBySuffix(parent, set) {
			out = append(out, d)
		}
	}
	return out
}

// pruneExactAgainstSuffixes removes exact hostnames already matched by any suffix.
func pruneExactAgainstSuffixes(exact, suffixes []string) []string {
	if len(exact) == 0 {
		return nil
	}
	suffixSet := make(map[string]struct{}, len(suffixes))
	for _, s := range suffixes {
		suffixSet[s] = struct{}{}
	}
	out := make([]string, 0, len(exact))
	seen := make(map[string]struct{}, len(exact))
	for _, host := range exact {
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		if !coveredBySuffix(host, suffixSet) {
			out = append(out, host)
		}
	}
	return out
}
