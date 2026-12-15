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
