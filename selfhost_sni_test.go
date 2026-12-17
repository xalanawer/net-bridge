// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xalanawer/net-bridge/internal/sniauth"
)

func TestSelfHostSNIRouting(t *testing.T) {
	a := sampleAccess(t)
	for _, tc := range []struct {
		name               string
		split, quic, proxy bool
	}{
		{"separate", true, false, true},
		{"quic-proxy-priority", true, true, true},
		{"dns-only", true, true, false},
		{"legacy", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config{Access: &a, HTTPPort: 8080, SOCKSPort: 1080, UDPEnabled: true, HTTP3Enabled: tc.quic, DNSDomains: "example.net"}
			if tc.proxy {
				c.ProxyDomains = "cdn.example.net"
			}
			if tc.split {
				c.sniRelay = &a.Server
			}
			data, err := c.tunnelConfig(0, false)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Route struct {
					Rules []struct {
						Action, Network, Outbound string
						Port                      any
						Set                       []string `json:"rule_set"`
						Address                   string   `json:"override_address"`
					}
				}
				Outbounds []struct {
					Tag, Password string
					TLS           struct {
						Certificate string
						Insecure    bool
					}
				}
			}
			if err = json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, o := range doc.Outbounds {
				if o.Tag == selfHostSNITag {
					found = true
					_, token, _ := sniauth.Credentials(a.Server.Password)
					if o.TLS.Insecure || o.TLS.Certificate != a.Server.Certificate || o.Password != token {
						t.Fatal("unprotected SNI outbound")
					}
				}
			}
			if found != tc.split {
				t.Fatal("wrong SNI availability")
			}
			before := true
			seen := [2]map[string]string{{}, {}}
			i := 0
			for _, r := range doc.Route.Rules {
				if r.Action == "sniff" {
					before = false
					i = 1
					continue
				}
				if len(r.Set) != 1 || (r.Port != nil && r.Port != float64(443)) {
					continue
				}
				key := r.Set[0] + r.Network
				switch r.Set[0] {
				case ruleSetDNS:
					if seen[i][ruleSetSelected+r.Network] != "" {
						t.Fatal("generic rule shadows SNI")
					}
					if tc.proxy && (r.Network == "tcp" || tc.quic) && seen[i][ruleSetProxy+r.Network] != selfHostOutboundTag {
						t.Fatal("proxy precedence lost")
					}
					if r.Network == "tcp" && (r.Port != float64(443) || r.Address+":443" != sniauth.Target) {
						t.Fatal("wrong SNI destination")
					}
				}
				value := r.Outbound
				if r.Action == "reject" {
					value = "reject"
				}
				seen[i][key] = value
			}
			if before {
				t.Fatal("no sniff")
			}
			for _, side := range seen {
				if tc.split && (side[ruleSetDNS+"tcp"] != selfHostSNITag || side[ruleSetDNS+"udp"] != "reject") {
					t.Fatal("missing TCP or UDP decision", side)
				}
				if side[ruleSetSelected+"tcp"] != selfHostOutboundTag {
					t.Fatal("lost handling of non-443 TCP")
				}
			}
			probe, err := c.tunnelConfig(18000, false)
			if err != nil || strings.Contains(string(probe), selfHostSNITag) {
				t.Fatal("setup probe must remain independent", err)
			}
		})
	}
}

func TestSelfHostSNISkipsIneligibleKeys(t *testing.T) {
	a := sampleAccess(t)
	c := config{Access: &a, DNSDomains: "chatgpt.com", ProxyDomains: "chatgpt.com", sniRelay: &a.Server}
	if note := c.selectSNI(t.Context()); note != "" || c.sniRelay != nil {
		t.Fatal("proxy-only session attempted SNI")
	}
	c.ProxyDomains = ""
	a.MaxUpMbps = 5
	if note := c.selectSNI(t.Context()); note != sniLimited || c.sniRelay != nil {
		t.Fatal("rate-capped key must use Hysteria")
	}
}
