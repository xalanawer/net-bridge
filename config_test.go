// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestServicePresetsUseSeparateRoutes(t *testing.T) {
	c, err := loadConfig(filepath.Join(t.TempDir(), "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	dns, err := domainRules(c.DNSDomains)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains("\n"+c.DNSDomains+"\n", "\n*.chatgpt.com\n") {
		t.Fatal("the default SmartDNS suffix must survive publication from the client profile")
	}
	proxy, err := domainRules(c.ProxyDomains)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"chatgpt.com", "auth.openai.com", "gemini.google.com",
		"platform.claude.com", "files.claudeusercontent.com",
		"accounts.x.ai", "grok.com"} {
		if !matchesDomain(host, dns) || matchesDomain(host, proxy) {
			t.Errorf("%s must use DNS, not the proxy defaults", host)
		}
	}
	for _, host := range []string{"www.youtube.com", "rr1---sn.example.googlevideo.com", "web.telegram.org", "t.me"} {
		if !matchesDomain(host, proxy) || matchesDomain(host, dns) {
			t.Errorf("%s must use the proxy defaults", host)
		}
	}
}

func TestDomainGroupHeadingsDoNotAffectRouting(t *testing.T) {
	rules, err := domainRules("# Gemini и Antigravity\r\ngemini.google.com\r\n\r\n# Telegram\r\n*.telegram.org\r\n")
	if err != nil || len(rules) != 2 || rules[0] != "gemini.google.com" || rules[1] != "telegram.org" {
		t.Fatalf("unexpected rules %v: %v", rules, err)
	}
}

func TestParseDomainRulesDistinguishesExactAndSuffix(t *testing.T) {
	exact, suffix, err := parseDomainRules("# Services\nchatgpt.com\n*.openai.com\napi.openai.com\n*.sub.openai.com\n")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(exact, []string{"chatgpt.com", "api.openai.com"}) {
		t.Fatalf("unexpected exact list: %v", exact)
	}
	if !slices.Equal(suffix, []string{"openai.com", "sub.openai.com"}) {
		t.Fatalf("unexpected suffix list: %v", suffix)
	}
	prunedSuffix := pruneDomainSuffixes(suffix)
	if !slices.Equal(prunedSuffix, []string{"openai.com"}) {
		t.Fatalf("pruneDomainSuffixes failed: %v", prunedSuffix)
	}
	prunedExact := pruneExactAgainstSuffixes(exact, prunedSuffix)
	if !slices.Equal(prunedExact, []string{"chatgpt.com"}) {
		t.Fatalf("pruneExactAgainstSuffixes failed: %v", prunedExact)
	}
}

func TestMigrateLegacyDomainsAndRespectEmptyLists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, []byte(`{"domains":"chatgpt.com\ncustom.example.net"}`), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	proxy, _ := domainRules(c.ProxyDomains)
	if !matchesDomain("custom.example.net", proxy) || matchesDomain("chatgpt.com", proxy) {
		t.Fatal("migration lost a custom proxy rule or retained a default DNS service in Proxy")
	}
	if err := os.WriteFile(path, []byte(`{"dnsDomains":"","proxyDomains":""}`), 0600); err != nil {
		t.Fatal(err)
	}
	clearCfg, err := loadConfig(path)
	if err != nil || clearCfg.DNSDomains != "" || clearCfg.ProxyDomains != "" {
		t.Fatal("empty lists must survive profile loading")
	}
}

func TestLegacyProfileMigratesToGlobalAndValidatesIP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.json")
	err := os.WriteFile(path, []byte(`{"transport":"ssh","sshHost":"proxy","dnsEnabled":false,"doh":"https://1.1.1.1/dns-query","httpsProxy":"https://example.net"}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Transport != "global" || !c.DNSEnabled || c.DoH != "" || c.HTTPSProxy != "https://example.net" {
		t.Fatalf("legacy profile migration failed: %+v", c)
	}
	if err := c.validate(); err == nil {
		t.Fatal("a missing DoH endpoint must prevent startup")
	}
	for _, badIP := range []string{"0.0.0.1", "10.0.0.1", "127.0.0.1", "192.0.2.10", "198.18.0.1"} {
		if _, err := publicServerIP(badIP); err == nil {
			t.Errorf("publicServerIP accepted reserved IP %s", badIP)
		}
	}
	if got, err := publicServerIP("24.48.64.5"); err != nil || got != "24.48.64.5" {
		t.Fatalf("publicServerIP rejected valid public IP: %q, %v", got, err)
	}
}
