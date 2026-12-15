// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

func TestSelfHostMultiSessionPreservesPolicyAndPin(t *testing.T) {
	a := sampleAccess(t)
	a.Server.Port = 9443
	c := config{
		AccessID: "one", Access: &a, HTTPPort: 8080, SOCKSPort: 1080,
		DNSDomains:   "roblox.com\n*.roblox.com\n*.rbxcdn.com",
		ProxyDomains: "discord.com\n*.roblox.com",
	}
	baseRelay, err := hysteriaOutbound(&a.Server, selfHostOutboundTag)
	if err != nil {
		t.Fatal(err)
	}
	delete(baseRelay, "network")
	rawBase, err := json.Marshal(baseRelay)
	if err != nil {
		t.Fatal(err)
	}
	var expectedRelay map[string]any
	if err := json.Unmarshal(rawBase, &expectedRelay); err != nil {
		t.Fatal(err)
	}

	type fields = map[string]any
	type document struct {
		Outbounds []fields
		DNS       fields
		Route     struct {
			Final    string
			Rules    []fields
			RuleSets []fields `json:"rule_set"`
		}
	}
	generate := func(c config, probe int) document {
		t.Helper()
		b, err := c.tunnelConfig(probe, false)
		if err != nil {
			t.Fatal(err)
		}
		var doc document
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	for _, udp := range []bool{false, true} {
		c.UDPEnabled = udp
		got := generate(c, 0)
		if len(got.Outbounds) != selfHostSessionCount+2 {
			t.Fatalf("expected %d outbounds, got %d", selfHostSessionCount+2, len(got.Outbounds))
		}
		group := got.Outbounds[selfHostSessionCount+1]
		if group["type"] != "urltest" || group["tag"] != selfHostOutboundTag ||
			group["interrupt_exist_connections"] != false || group["url"] != connectivityCheckURL ||
			group["interval"] != "90s" {
			t.Fatalf("unexpected urltest group: %#v", group)
		}
		tags := group["outbounds"].([]any)
		if len(tags) != selfHostSessionCount {
			t.Fatalf("expected %d candidate tags, got %d", selfHostSessionCount, len(tags))
		}
		for i := range selfHostSessionCount {
			out := got.Outbounds[1+i]
			rule := got.Route.Rules[2+i]
			if out["server_port"] != float64(a.Server.Port) || out["tag"] != tags[i] || slices.Index(tags, tags[i]) != i ||
				rule["outbound"] != tags[i] || rule["inbound"] != "local-http" || rule["network"] != "tcp" ||
				rule["source_ip_cidr"] != []string{"127.0.0.2/32", "127.0.0.3/32", "127.0.0.4/32"}[i] {
				t.Fatalf("path %d references are missing or incorrectly scoped: out=%#v rule=%#v", i, out, rule)
			}
			tls := out["tls"].(map[string]any)
			if tls["handshake_timeout"] != "3s" {
				t.Fatalf("path %d authentication timeout must be 3s, got %v", i, tls["handshake_timeout"])
			}
			delete(tls, "handshake_timeout")
			out["tag"] = selfHostOutboundTag
			if !reflect.DeepEqual(out, expectedRelay) {
				t.Fatalf("path %d changed relay identity or transport options", i)
			}
		}
		probe := generate(c, 19123)
		if len(probe.Outbounds) != 2 || probe.Outbounds[1]["type"] != "hysteria2" ||
			probe.Outbounds[1]["tag"] != selfHostOutboundTag {
			t.Fatalf("probe should use a single direct relay: %#v", probe.Outbounds)
		}
		probeTLS := probe.Outbounds[1]["tls"].(map[string]any)
		if probeTLS["handshake_timeout"] != "5s" {
			t.Fatalf("probe authentication timeout must be 5s, got %v", probeTLS["handshake_timeout"])
		}
		delete(probeTLS, "handshake_timeout")
		if !reflect.DeepEqual(probe.Outbounds[1], expectedRelay) {
			t.Fatal("probe relay changed identity or transport options")
		}
	}
}

func TestDefaultSelfHostSetupPortIsNon443(t *testing.T) {
	d := &desktop{}
	d.resetSetup()
	if d.setup.relayPort != "9443" {
		t.Fatalf("expected default Self-Hosted UDP port 9443, got %q", d.setup.relayPort)
	}
}

func TestSelfHostPerformanceTuningDefaults(t *testing.T) {
	a := sampleAccess(t)
	a.Server.Port = 9443
	c := config{
		AccessID: "one", Access: &a, HTTPPort: 8080, SOCKSPort: 1080,
		UDPEnabled:   true,
		DNSDomains:   "roblox.com\n*.roblox.com",
		ProxyDomains: "discord.com",
	}
	raw, err := c.tunnelConfigWithOptions(0, false, 0, "fakeip-cache.db")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	// Verify TUN MTU = 1380
	var tunMTU float64
	for _, item := range doc["inbounds"].([]any) {
		in := item.(map[string]any)
		if in["type"] == "tun" {
			tunMTU = in["mtu"].(float64)
		}
	}
	if tunMTU != 1380 {
		t.Fatalf("expected TUN MTU 1380, got %v", tunMTU)
	}
	// Verify store_fakeip is false (in-RAM FakeIP avoids bbolt fsync stalls)
	exp := doc["experimental"].(map[string]any)
	cf := exp["cache_file"].(map[string]any)
	if cf["store_fakeip"] != false {
		t.Fatalf("expected store_fakeip=false, got %v", cf["store_fakeip"])
	}
	// Verify rewrite_ttl == 60 on FakeIP A rule
	dns := doc["dns"].(map[string]any)
	sawTTL60 := false
	for _, item := range dns["rules"].([]any) {
		r := item.(map[string]any)
		if r["server"] == "selected" && r["rewrite_ttl"] == float64(60) {
			sawTTL60 = true
		}
	}
	if !sawTTL60 {
		t.Fatal("expected rewrite_ttl=60 on FakeIP A rule")
	}
	// Verify FakeIP TCP and UDP/443 reject fast-paths appear before sniff (timeout 100ms)
	route := doc["route"].(map[string]any)
	fastIdx, fastUDPIdx, sniffIdx := -1, -1, -1
	for i, item := range route["rules"].([]any) {
		r := item.(map[string]any)
		if r["action"] == "route" && r["outbound"] == selfHostOutboundTag && r["network"] == "tcp" && r["rule_set"] != nil && fastIdx == -1 {
			fastIdx = i
		}
		if r["action"] == "reject" && r["network"] == "udp" && r["port"] == float64(443) && r["rule_set"] != nil && fastUDPIdx == -1 {
			fastUDPIdx = i
		}
		if r["action"] == "sniff" {
			sniffIdx = i
			if r["timeout"] != "100ms" {
				t.Fatalf("expected sniff timeout 100ms, got %v", r["timeout"])
			}
		}
	}
	if fastIdx == -1 || fastUDPIdx == -1 || sniffIdx == -1 || fastIdx >= sniffIdx || fastUDPIdx >= sniffIdx {
		t.Fatalf("expected FakeIP TCP and UDP/443 fast-paths before sniff, got fastIdx=%d fastUDPIdx=%d sniffIdx=%d", fastIdx, fastUDPIdx, sniffIdx)
	}
	// Verify urltest tolerance == 15
	outbounds := doc["outbounds"].([]any)
	group := outbounds[len(outbounds)-1].(map[string]any)
	if group["tolerance"] != float64(15) {
		t.Fatalf("expected urltest tolerance 15, got %v", group["tolerance"])
	}
}
