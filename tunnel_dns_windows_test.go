// SPDX-License-Identifier: GPL-3.0-or-later

//go:build netbridge_integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/windows"
)

func TestTunnelDNSUsesSeparateResolvers(t *testing.T) {
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	toolsDir := filepath.Join(cache, "NetBridge", "tools")
	requireSingBox(t, toolsDir)
	primary := serveTunnelTestDNS(t, "192.0.2.10", true)
	smart := serveTunnelTestDNS(t, "192.0.2.30", false)
	c := config{
		DoH: "https://dns.example.com/dns-query", DoHIP: "24.48.64.5",
		HTTPSProxy: "https://test:password@dns.example.com",
		HTTPPort:   8080, SOCKSPort: 1080,
		DNSDomains: "smart.example.net", ProxyDomains: "proxy.example.net",
	}
	if err := c.nextFakePool(t.TempDir(), false); err != nil {
		t.Fatal(err)
	}
	generated, err := c.tunnelConfig(0, false)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := json.Unmarshal(generated, &settings); err != nil {
		t.Fatal(err)
	}
	resolvers := map[string]int{networkDNSTag: primary, "smart": smart, "private-dns": smart}
	options := settings["dns"].(map[string]any)
	servers := options["servers"].([]any)
	if options["final"] != networkDNSTag || settings["route"].(map[string]any)["final"] != "direct" || len(servers) != 4 {
		t.Fatal("ordinary domains must use the network DNS and direct routing")
	}
	for i, entry := range servers {
		server := entry.(map[string]any)
		tag := server["tag"].(string)
		if tag == networkDNSTag && (server["type"] != "local" || server["detour"] != nil || server["prefer_go"] != true) {
			t.Fatal("ordinary DNS must use the Windows network adapter directly")
		}
		if port, ok := resolvers[tag]; ok {
			servers[i] = map[string]any{"tag": tag, "type": "udp", "server": "127.0.0.1", "server_port": port}
			delete(resolvers, tag)
		}
	}
	if len(resolvers) != 0 {
		t.Fatalf("generated config is missing DNS transports: %v", resolvers)
	}
	// Use a loopback DNS listener to exercise the generated rules without touching the live TUN.
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	listener.Close()
	settings["inbounds"] = []map[string]any{{"tag": "dns-test", "type": "direct", "listen": "127.0.0.1", "listen_port": port, "network": "udp"}}
	settings["route"] = map[string]any{
		"rule_set": settings["route"].(map[string]any)["rule_set"],
		"final":    "direct", "default_domain_resolver": networkDNSTag,
		"rules": []map[string]any{{"inbound": "dns-test", "action": "hijack-dns"}},
	}
	data, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(toolsDir, singBox.file), "run", "-c", "stdin", "--disable-color")
	cmd.Dir = toolsDir
	cmd.Stdin = bytes.NewReader(data)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NEW_CONSOLE}
	var log bytes.Buffer
	cmd.Stderr, cmd.Stdout = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	query := func(name string, record uint16, timeout time.Duration) (*dns.Msg, error) {
		client := dns.Client{Net: "udp", Timeout: timeout}
		reply, _, err := client.ExchangeContext(ctx, new(dns.Msg).SetQuestion(name, record), loopback(port))
		return reply, err
	}
	for deadline := time.Now().Add(4 * time.Second); ; {
		if _, err := query("healthy.example.net.", dns.TypeA, 100*time.Millisecond); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("isolated DNS listener did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	_, pool, _ := net.ParseCIDR(c.pool4())
	used := map[string]bool{}
	for _, tc := range []struct {
		name, address string
		rcode         int
	}{
		{"healthy.example.net.", "192.0.2.10", dns.RcodeSuccess},
		{"servfail.example.net.", "", dns.RcodeServerFailure},
		{"absent.example.net.", "", dns.RcodeNameError},
		{"resolver.home.arpa.", "", dns.RcodeServerFailure},
		{"smart.example.net.", "fake", dns.RcodeSuccess},
		{"proxy.example.net.", "fake", dns.RcodeSuccess},
	} {
		reply, err := query(tc.name, dns.TypeA, 4*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if reply.Rcode != tc.rcode {
			t.Fatalf("%s: rcode = %d, want %d", tc.name, reply.Rcode, tc.rcode)
		}
		if tc.address != "" {
			if len(reply.Answer) != 1 {
				t.Fatalf("%s: answers = %v", tc.name, reply.Answer)
			}
			record, ok := reply.Answer[0].(*dns.A)
			if ok && tc.address == "fake" {
				if !pool.Contains(record.A) || used[record.A.String()] {
					t.Fatalf("invalid or duplicate fake address %v", record.A)
				}
				used[record.A.String()] = true
				continue
			}
			if !ok || record.A.String() != tc.address {
				t.Fatalf("%s: answer = %v, want %s", tc.name, reply.Answer[0], tc.address)
			}
		}
	}
	reply, err := query("healthy.example.net.", dns.TypeHTTPS, 4*time.Second)
	if err != nil || len(reply.Answer) != 1 {
		t.Fatalf("HTTPS DNS answer: %v, %v", reply, err)
	}
	hints := reply.Answer[0].(*dns.HTTPS).Value
	if len(hints) != 1 || hints[0].Key() != dns.SVCB_IPV4HINT {
		t.Fatalf("unexpected HTTPS address hints on IPv4 network: %v", hints)
	}
	// A burst entirely inside the synthetic suffix must use the current
	// generation. Neither a real upstream answer nor duplicate allocation
	// is acceptable before the pool wraps.
	const count = 1024
	ips := make([]string, count)
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := worker; i < count; i += 8 {
				reply, err := query(fmt.Sprintf("q%d.proxy.example.net.", i), dns.TypeA, 3*time.Second)
				if err != nil || reply == nil || len(reply.Answer) != 1 {
					t.Errorf("query %d: %v", i, err)
					return
				}
				a, ok := reply.Answer[0].(*dns.A)
				if !ok || !pool.Contains(a.A) {
					t.Errorf("non-FakeIP answer at %d", i)
					return
				}
				ips[i] = a.A.String()
			}
		})
	}
	wg.Wait()
	for _, ip := range ips {
		if ip == "" || used[ip] {
			t.Fatalf("invalid or duplicate allocation %s", ip)
		}
		used[ip] = true
	}
}

func serveTunnelTestDNS(t *testing.T, address string, primary bool) int {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	server := &dns.Server{
		PacketConn: conn, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
			q := query.Question[0]
			reply := new(dns.Msg).SetReply(query)
			if primary {
				switch q.Name {
				case "servfail.example.net.", "resolver.home.arpa.":
					w.WriteMsg(reply.SetRcode(query, dns.RcodeServerFailure))
					return
				case "absent.example.net.":
					w.WriteMsg(reply.SetRcode(query, dns.RcodeNameError))
					return
				}
			}
			header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 30}
			switch q.Qtype {
			case dns.TypeA:
				reply.Answer = []dns.RR{&dns.A{Hdr: header, A: net.ParseIP(address)}}
			case dns.TypeHTTPS:
				reply.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
					Hdr: header, Priority: 1, Target: ".", Value: []dns.SVCBKeyValue{
						&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP(address)}},
						&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::1")}},
					},
				}}}
			}
			w.WriteMsg(reply)
		}),
	}
	go server.ActivateAndServe()
	<-started
	t.Cleanup(func() { server.Shutdown() })
	return conn.LocalAddr().(*net.UDPAddr).Port
}
