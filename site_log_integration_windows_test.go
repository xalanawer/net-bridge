// SPDX-License-Identifier: GPL-3.0-or-later

//go:build netbridge_integration

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/xalanawer/net-bridge/internal/sniauth"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/windows"
)

// Keep real FakeIP and outbound logging, substituting only loopback listeners
// for the Windows adapter and both remote endpoints.
func TestSiteLoggingRealSingBox(t *testing.T) {
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	toolsDir := filepath.Join(cache, "NetBridge", "tools")
	requireSingBox(t, toolsDir)
	listener := func() net.Listener {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	destination := listener()
	port := destination.Addr().(*net.TCPAddr).Port
	inbound := listener()
	proxyPort := inbound.Addr().(*net.TCPAddr).Port
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsPort := packet.LocalAddr().(*net.UDPAddr).Port
	packet.Close()
	inbound.Close()

	const relayHost = "relay.example.net"
	const splitHost = "dns.example.net"
	const key = "friend:123456789012345678901234"
	name, token, _ := sniauth.Credentials(key)
	verified := make(chan bool, 3)
	ingress := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := r.Method == "CONNECT" && r.RequestURI == sniauth.Target && r.Header.Get("Proxy-Authorization") == "Basic "+base64.StdEncoding.EncodeToString([]byte(name+":"+token))
		verified <- ok
		if !ok {
			w.WriteHeader(403)
			return
		}
		w.Header().Set(sniauth.Marker, "1")
		w.WriteHeader(200)
	}))
	defer ingress.Close()
	profile := hysteriaProfile{Server: "127.0.0.1", Port: ingress.Listener.Addr().(*net.TCPAddr).Port, ServerName: "127.0.0.1", Password: key, Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ingress.Certificate().Raw}))}
	if !probeSNI(t.Context(), &profile) || !<-verified {
		t.Fatal("preflight failed")
	}
	split, err := sniOutbound(&profile)
	if err != nil {
		t.Fatal(err)
	}

	c := config{logRoutes: true, DNSDomains: "smart.example.net", ProxyDomains: "proxy.example.net"}
	type fields = map[string]any
	cfg := fields{
		"log": fields{"level": c.engineLogLevel(0)},
		"dns": fields{"servers": []fields{{"type": "udp", "tag": "local", "server": "127.0.0.1", "server_port": port}, {"type": "fakeip", "tag": "fake", "inet4_range": fakeIPv4}},
			"rules": []fields{{"domain": []string{c.DNSDomains, c.ProxyDomains, relayHost, splitHost}, "query_type": "A", "action": "route", "server": "fake"}}, "final": "local"},
		"inbounds": []fields{
			{"type": "direct", "tag": "dns-test", "listen": "127.0.0.1", "listen_port": dnsPort, "network": "udp"},
			{"type": "http", "tag": "local-http", "listen": "127.0.0.1", "listen_port": proxyPort},
		},
		"outbounds": []fields{split,
			{"type": "direct", "tag": "smart-tcp"},
			{"type": "hysteria2", "tag": "self-hosted-1", "server": "127.0.0.1", "server_port": port, "password": "test",
				"tls": fields{"enabled": true, "server_name": relayHost}},
			{"type": "naive", "tag": "vps-proxy", "server": "127.0.0.1", "server_port": port, "username": "test", "password": "test",
				"tls": fields{"enabled": true, "server_name": "proxy.example.net"}},
		},
		"route": fields{"default_domain_resolver": "local", "rules": []fields{
			{"inbound": "dns-test", "action": "hijack-dns"},
			{"domain": c.DNSDomains, "action": "route", "outbound": "smart-tcp", "override_address": "127.0.0.1", "override_port": port},
			{"domain": c.ProxyDomains, "action": "route", "outbound": "vps-proxy"},
			{"domain": splitHost, "network": "tcp", "port": 443, "action": "route", "outbound": selfHostSNITag, "override_address": "sni.invalid"},
			{"domain": relayHost, "action": "route", "outbound": "self-hosted-1"},
			{"action": "reject"},
		}},
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(toolsDir, singBox.file), "run", "-c", "stdin", "--disable-color")
	cmd.Dir = toolsDir
	cmd.Stdin = bytes.NewReader(data)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NEW_CONSOLE}
	var tail runtimeLogTail
	visits := make(chan siteVisit, siteBatchSize)
	c.DNSDomains += "\n" + relayHost + "\n" + splitHost
	sink := newSiteLogWriter(c, &tail, visits)
	cmd.Stdout, cmd.Stderr = sink, sink
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(string(tail.data[:tail.used]))
		}
	}()
	client := &dns.Client{Net: "udp", Timeout: 200 * time.Millisecond}
	for _, want := range []siteVisit{{"smart.example.net", viaDNS}, {c.ProxyDomains, viaProxy}, {relayHost, viaDNSProxy}, {splitHost, viaDNS}} {
		var ip string
		for until := time.Now().Add(4 * time.Second); time.Now().Before(until); {
			response, _, err := client.ExchangeContext(ctx, new(dns.Msg).SetQuestion(want.Host+".", dns.TypeA), loopback(dnsPort))
			if err == nil && len(response.Answer) > 0 {
				ip = response.Answer[0].(*dns.A).A.String()
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		if ip == "" {
			t.Fatal("no FakeIP", want)
		}
		if len(visits) > 0 {
			t.Fatal("recorded isolated DNS lookup")
		}
		conn, err := net.DialTimeout("tcp4", loopback(proxyPort), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = fmt.Fprintf(conn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", ip, ip); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-visits:
			if got != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing route", want)
		}
	}
	select {
	case ok := <-verified:
		if !ok {
			t.Fatal("wrong CONNECT or authentication")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("sing-box did not authenticate the separate TCP route")
	}
}
