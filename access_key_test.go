// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func sampleAccess(t *testing.T) managedAccess {
	t.Helper()
	return sampleAccessUntil(t, time.Now().Add(time.Hour))
}

func sampleAccessUntil(t *testing.T, until time.Time) managedAccess {
	t.Helper()
	const ip = "24.48.64.5"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP(ip)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: until,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return managedAccess{
		Server: hysteriaProfile{
			Server: ip, ServerName: ip, Port: 443, Password: "friend:" + strings.Repeat("x", 36),
			Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		},
		DNSDomains: "chatgpt.com", ProxyDomains: "discord.com\ntelegram.org",
	}
}

func TestAccessKeyRoundTrip(t *testing.T) {
	expected := sampleAccess(t)
	key, err := encodeAccessKey(expected)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeAccessKey(" " + key + "\r\n")
	if err != nil || !reflect.DeepEqual(decoded, expected) {
		t.Fatal("access key did not round-trip")
	}
	if _, err := decodeAccessKey("netbridge://v2/" + key); err == nil {
		t.Fatal("accepted an unsupported key")
	}
	expected.Server.ServerName = "another.example"
	if _, err := encodeAccessKey(expected); err == nil {
		t.Fatal("accepted a key for another server")
	}
}

func TestSelfHostRoutesSelectedTCPAndDiscordUDP(t *testing.T) {
	access := sampleAccess(t)
	c := config{
		Access: &access, HTTPPort: 8080, SOCKSPort: 1080, UDPEnabled: true,
		DNSDomains: access.DNSDomains, ProxyDomains: access.ProxyDomains,
	}
	generated, err := c.tunnelConfig(0, true)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Route struct {
			Final string
			Rules []map[string]any
		}
		DNS struct {
			Final   string
			Servers []map[string]any
		}
		Outbounds []map[string]any
	}
	if err := json.Unmarshal(generated, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Outbounds) != selfHostSessionCount+2 ||
		result.Outbounds[0]["type"] != "direct" ||
		result.Outbounds[1]["type"] != "hysteria2" ||
		result.Outbounds[1]["network"] != nil ||
		result.Outbounds[selfHostSessionCount+1]["type"] != "urltest" ||
		result.Outbounds[selfHostSessionCount+1]["tag"] != selfHostOutboundTag ||
		result.Route.Final != "direct" ||
		result.DNS.Final != networkDNSTag || len(result.DNS.Servers) != 3 ||
		result.DNS.Servers[0]["detour"] != selfHostOutboundTag ||
		result.DNS.Servers[2]["tag"] != networkDNSTag || result.DNS.Servers[2]["type"] != "local" ||
		result.DNS.Servers[2]["detour"] != nil {
		t.Fatal("Self-Hosted relay, direct route or DNS detour is missing")
	}
	var selectedTCP, discordUDP bool
	for _, rule := range result.Route.Rules {
		if rule["outbound"] == selfHostOutboundTag {
			selectedTCP = selectedTCP || ((rule["rule_set"] != nil || rule["domain_suffix"] != nil) && rule["network"] == "tcp")
			discordUDP = discordUDP || (rule["process_name"] != nil && rule["network"] == "udp")
		}
	}
	if !selectedTCP || !discordUDP {
		t.Fatal("selected TCP and Discord UDP must go through the relay")
	}
}
