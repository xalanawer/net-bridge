// SPDX-License-Identifier: GPL-3.0-or-later

//go:build netbridge_integration

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Explicit opt-in only. Pin the deployment to the SSH-verified certificate,
// use the local profile without exposing it in the command line or test log.
// Smoke-test the generated split rules with a temporary loopback HTTP listener
// in place of TUN. There are no system proxy, route or DNS changes.
func TestSelfHostSNILive(t *testing.T) {
	pin := os.Getenv("NETBRIDGE_SNI_TEST_CERT_SHA256")
	if pin == "" {
		t.Skip("requires explicit selection of an SSH-verified VPS")
	}
	work := filepath.Join(os.Getenv("LOCALAPPDATA"), "NetBridge")
	cfg, err := loadConfig(filepath.Join(work, "client.json"))
	if err != nil || cfg.AccessID == "" {
		t.Fatal("no active Self-Hosted profile")
	}
	saved, err := loadStoredAccess(work, cfg.AccessID)
	if err != nil {
		t.Fatal("cannot read the saved access key")
	}
	a := saved.Connection
	if a.validate() != nil || !strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256([]byte(a.Server.Certificate))), pin) {
		t.Fatal("active profile does not match the VPS")
	}
	t.Log("verified active profile and VPS certificate")
	if os.Getenv("NETBRIDGE_SNI_TEST_CONNECT") != "1" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 42*time.Second)
	defer cancel()
	c := config{Access: &a, HTTPPort: 8080, SOCKSPort: 1080, logRoutes: true, DNSDomains: "chatgpt.com\nexample.org", ProxyDomains: "example.org", UDPEnabled: true}
	if note := c.selectSNI(ctx); note != "" || c.sniRelay == nil {
		t.Fatal("authenticated SNI preflight failed", note)
	}
	toolsDir := filepath.Join(work, "tools")
	requireSingBox(t, toolsDir)
	settings, err := c.tunnelConfig(0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(settings)
	type fields = map[string]any
	var doc fields
	if err = json.Unmarshal(settings, &doc); err != nil {
		t.Fatal(err)
	}
	inbound, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := inbound.Addr().(*net.TCPAddr).Port
	inbound.Close()
	secret := newAccessID()
	doc["inbounds"] = []fields{{"type": "http", "tag": "local-http", "listen": "127.0.0.1", "listen_port": port, "users": []fields{{"username": "netbridge", "password": secret}}}}
	r := doc["route"].(fields)
	// Keep the candidate references and the same startup proxy check
	// that the real TUN worker runs before signaling readiness.
	c.HTTPPort, c.localSecret = port, secret
	var probes []string
	for _, target := range proxyProbeURLs {
		u, _ := url.Parse(target)
		probes = append(probes, u.Hostname())
	}
	rules := []fields{{"domain": probes, "action": "route", "outbound": selfHostOutboundTag}}
	for _, raw := range r["rules"].([]any) {
		rule := raw.(fields)
		if (rule["inbound"] == nil && rule["rule_set"] != nil) || (rule["inbound"] == "local-http" && rule["source_ip_cidr"] != nil) {
			rules = append(rules, rule)
		}
	}
	r["rules"] = append(rules, fields{"action": "reject"})
	// An already active TUN can otherwise capture the test process and
	// force all client-to-VPS traffic through a second local adapter.
	if iface := os.Getenv("NETBRIDGE_SNI_TEST_INTERFACE"); iface != "" {
		if _, err := net.InterfaceByName(iface); err != nil {
			t.Fatal(err)
		}
		delete(r, "auto_detect_interface")
		r["default_interface"] = iface
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(data)
	cmd := exec.CommandContext(ctx, filepath.Join(toolsDir, singBox.file), "run", "-c", "stdin", "--disable-color")
	cmd.Dir = toolsDir
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NEW_CONSOLE}
	cmd.Stdin = bytes.NewReader(data)
	var tail runtimeLogTail
	visits := make(chan siteVisit, siteBatchSize)
	sink := newSiteLogWriter(c, &tail, visits)
	cmd.Stdout, cmd.Stderr = sink, sink
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			msg := extractSingBoxErrorDetail(string(tail.data[:tail.used]), tail.truncated)
			for _, s := range []string{a.Server.Server, a.Server.Password, secret} {
				msg = strings.ReplaceAll(msg, s, "[redacted]")
			}
			t.Log(msg)
			for len(visits) > 0 {
				t.Log("selected", <-visits)
			}
		}
	}()
	endpoint := loopback(port)
	for until := time.Now().Add(4 * time.Second); ; {
		conn, err := net.DialTimeout("tcp4", endpoint, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(until) {
			t.Fatal("sing-box startup failed")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := verifyProxy(ctx, c); err != nil {
		t.Error("proxy startup probe failed")
	}
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: endpoint, User: url.UserPassword("netbridge", secret)})}
	defer transport.CloseIdleConnections()
	for _, want := range []siteVisit{{"chatgpt.com", viaDNS}, {"example.org", viaProxy}} {
		sub, cancelRequest := context.WithTimeout(ctx, 16*time.Second)
		req, _ := http.NewRequestWithContext(sub, "HEAD", "https://"+want.Host+"/", nil)
		res, err := transport.RoundTrip(req)
		cancelRequest()
		if err == nil {
			res.Body.Close()
			if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
				t.Fatal("missing verified website TLS chain")
			}
		}
		select {
		case got := <-visits:
			if got != want {
				t.Fatal("wrong route", got, want)
			}
			if err != nil {
				t.Errorf("[%s] %s route selected but request failed: %v", got.Via, got.Host, err)
			} else {
				t.Logf("[%s] %s verified site TLS, HTTP %d", got.Via, got.Host, res.StatusCode)
			}
		case <-time.After(time.Second):
			t.Fatal("no route reported", want.Host)
		}
	}
}
