// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestAntigravityCompatibilityRouting(t *testing.T) {
	tests := []struct {
		name     string
		config   config
		outbound string
	}{
		{"VPS", config{
			DoH: "https://dns.example.net/dns-query", DoHIP: "24.48.64.5",
			HTTPSProxy: "https://local:fixture@dns.example.net",
		}, "vps-proxy"},
		{"Self-Hosted", config{Access: func() *managedAccess {
			access := sampleAccess(t)
			return &access
		}()}, selfHostOutboundTag},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := tt.config
			c.HTTPPort, c.SOCKSPort = 8080, 1080
			c.DNSDomains = "oauth2.googleapis.com\ncloudcode-pa.googleapis.com\nexample.net"
			c.ProxyDomains = "antigravity-pa.googleapis.com"
			data, err := c.tunnelConfigWithAntigravity(0, false, antigravityProxyPort)
			if err != nil {
				t.Fatal(err)
			}
			var settings struct {
				Inbounds []map[string]any
				Route    struct {
					Final string
					Rules []map[string]any
				}
			}
			if err := json.Unmarshal(data, &settings); err != nil {
				t.Fatal(err)
			}
			inbound := settings.Inbounds[len(settings.Inbounds)-1]
			if inbound["tag"] != antigravityInbound || inbound["listen"] != "127.0.0.1" ||
				inbound["listen_port"] != float64(antigravityProxyPort) {
				t.Fatalf("unexpected Antigravity proxy: %v", inbound)
			}
			first := settings.Route.Rules[0]
			if !reflect.DeepEqual(first["domain"], []any{"cloudcode-pa.googleapis.com", "antigravity-pa.googleapis.com"}) ||
				first["inbound"] != antigravityInbound || first["outbound"] != tt.outbound || settings.Route.Final != "direct" {
				t.Fatalf("unexpected Antigravity rule: %v", first)
			}
			for _, rule := range settings.Route.Rules[1:] {
				if rule["inbound"] == antigravityInbound && rule["outbound"] == "direct" {
					t.Fatalf("unexpected catch-all direct override for antigravity inbound: %v", rule)
				}
			}
			c.DNSDomains, c.ProxyDomains = "oauth2.googleapis.com", ""
			data, err = c.tunnelConfigWithAntigravity(0, false, antigravityProxyPort)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &settings); err != nil {
				t.Fatal(err)
			}
			if len(settings.Inbounds) != 3 {
				t.Fatal("configured no Antigravity APIs but enabled the compatibility proxy")
			}
		})
	}
}
