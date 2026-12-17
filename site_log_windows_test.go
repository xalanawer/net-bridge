// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kirpicheff/anyui"
)

func TestSiteLoggingRequiresOptInAndSkipsProbes(t *testing.T) {
	full := config{DoH: "https://dns.example.com/dns-query", DoHIP: "93.184.216.34", HTTPSProxy: "https://test:password@dns.example.com", HTTPPort: 8080, SOCKSPort: 1080, DNSDomains: "example.net"}
	for _, c := range []config{full, configWithAccess(full, sampleAccess(t))} {
		for _, tc := range []struct {
			on   bool
			port int
			want string
		}{{false, 0, "error"}, {true, 0, "debug"}, {true, 19001, "error"}} {
			c.logRoutes = tc.on
			raw, err := c.tunnelConfig(tc.port, false)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Log struct {
					Level  string
					Output string
				}
			}
			if err = json.Unmarshal(raw, &doc); err != nil || doc.Log.Level != tc.want || doc.Log.Output != "" {
				t.Fatal(tc, doc, err)
			}
		}
		raw, _ := json.Marshal(c)
		if strings.Contains(strings.ToLower(string(raw)), "logroutes") {
			t.Fatal("preference leaked to profile")
		}
	}
}

func TestSiteLoggingInterleavedRoutes(t *testing.T) {
	visits := make(chan siteVisit, siteBatchSize)
	var tail runtimeLogTail
	w := newSiteLogWriter(config{AccessID: "self", DNSDomains: "example.org", ProxyDomains: "cdn.example.org"}, &tail, visits)
	lines := []string{
		"INFO[0001] [1 0ms] inbound/tun[global]: inbound connection to 198.18.1.1:443",
		"DEBUG[0001] [1 1ms] router: found fakeip domain: Smart.Example.net.",
		"INFO[0001] [2 0ms] inbound/tun[global]: inbound connection to 198.18.1.2:443",
		"DEBUG[0001] [2 1ms] router: found fakeip domain: www.cdn.example.org",
		"INFO[0001] [2 2ms] outbound/hysteria2[self-hosted-1]: outbound connection to www.cdn.example.org:443",
		"INFO[0001] [1 3ms] outbound/direct[smart-tcp]: outbound connection to 192.0.2.1:443",
		"INFO[0001] [3 0ms] inbound/tun[global]: inbound packet connection to 192.0.2.6:443",
		"DEBUG[0001] [3 7ms] router: sniffed packet protocol: quic, domain: media.example.org, client: chromium",
		"INFO[0001] [3 8ms] outbound/hysteria2[self-hosted-backup-1]: outbound packet connection to 192.0.2.6:443",
		"INFO[0001] [4 0ms] inbound/tun[global]: inbound connection to 192.0.2.7:443",
		"DEBUG[0001] [4 2ms] router: sniffed protocol: tls, domain: video.example.com",
		"INFO[0001] [4 2ms] outbound/naive[vps-proxy]: outbound connection to 192.0.2.7:443",
		"INFO[0001] [5 0ms] inbound/http[local-http]: inbound connection to other.example.net:80",
		"INFO[0001] [5 1ms] outbound/direct[direct-private-dns]: outbound connection to other.example.net:80",
		"ERROR[0001] fatal test error",
	}
	for _, b := range []byte(strings.Join(lines, "\r\n") + "\r\n") {
		_, _ = w.Write([]byte{b})
	}
	close(visits)
	var got []siteVisit
	for v := range visits {
		got = append(got, v)
	}
	want := []siteVisit{{"www.cdn.example.org", viaProxy}, {"smart.example.net", viaDNS}, {"media.example.org", viaDNSProxy}, {"video.example.com", viaProxy}, {"other.example.net", viaDNSDirect}}
	if !slices.Equal(got, want) {
		t.Fatalf("routes %+v", got)
	}
	if string(tail.data[:tail.used]) != "ERROR[0001] fatal test error\n" {
		t.Fatal("diagnostics mixed with site observations")
	}
}

func TestSiteLoggingFiltersAndLimits(t *testing.T) {
	visits := make(chan siteVisit, 1)
	w := newSiteLogWriter(config{}, &runtimeLogTail{}, visits)
	for _, x := range []string{"https://login.example.net/token?secret=1", "name:pass@example.com", "192.0.2.2", "local", "example.net/abc", "a\tb.example", strings.Repeat("x", 9200)} {
		fmt.Fprintf(w, "INFO[0002] [2 0ms] inbound/tun[global]: inbound connection to 198.18.0.7:443\nDEBUG[0002] [2 1ms] router: found fakeip domain: %s\nINFO[0002] [2 1ms] outbound/naive[vps-proxy]: outbound connection to 198.18.0.7:443\n", x)
	}
	fmt.Fprintln(w, "INFO[0001] [4 0ms] inbound/http[local-http]: inbound connection to www.gstatic.com:443")
	fmt.Fprintln(w, "INFO[0001] [4 0ms] outbound/naive[vps-proxy]: outbound connection to www.gstatic.com:443")
	fmt.Fprintln(w, "INFO[0001] [5 0ms] inbound/tun[global]: inbound connection to 192.0.2.7:443")
	fmt.Fprintln(w, "DEBUG[0001] [5 1ms] router: sniffed protocol: tls, domain: direct.example.org")
	fmt.Fprintln(w, "INFO[0001] [5 2ms] outbound/direct[direct]: outbound connection to 192.0.2.7:443")
	fmt.Fprintln(w, "DEBUG[0001] [6 1ms] router: found fakeip domain: dns-only.example.org")
	if len(visits) != 0 {
		t.Fatal("logged invalid, direct, diagnostic or DNS-only traffic")
	}
	v := siteVisit{"test.example.org", viaProxy}
	now := time.Now()
	w.emit(v, now)
	w.emit(siteVisit{"drop.example.org", viaDNS}, now)
	if <-visits != v {
		t.Fatal("wrong site retained")
	}
	w.emit(v, now.Add(time.Second))
	if len(visits) != 0 {
		t.Fatal("duplicate within interval")
	}
	w.emit(v, now.Add(siteRepeatInterval))
	if len(visits) != 1 {
		t.Fatal("new visit suppressed")
	}
}

func TestSiteLoggingSessionAndJournal(t *testing.T) {
	s := &session{Context: t.Context()}
	a := controller{ctx: t.Context(), run: s, state: dashboard{Phase: "ready"}}
	visits := []siteVisit{{"ok.example.org", viaDNS}, {"name.example/a", viaProxy}, {"bad.example.org", "invalid"}}
	if a.setRouteLogging(true, false) == nil {
		t.Fatal("active session requires confirmation")
	}
	a.receiveSites(s, visits)
	if len(a.takeSites()) != 0 {
		t.Fatal("received while disabled")
	}
	a.routeLogging = true
	a.receiveSites(&session{}, visits)
	a.receiveSites(s, visits)
	list := a.takeSites()
	if len(list) != 1 || list[0] != visits[0] || len(a.takeSites()) != 0 {
		t.Fatal(list)
	}
	var l eventLog
	l.add(anyui.LogInfo, "connected")
	l.addSite(list[0])
	l.addSite(list[0])
	if len(l.entries) != 3 || !strings.Contains(l.plainText(), "[DNS] ok.example.org") {
		t.Fatal(l.plainText())
	}
	l.clearSites()
	if len(l.entries) != 1 || l.entries[0].Text != "connected" {
		t.Fatal(l.plainText())
	}
	for range maxEventLogEntries + 8 {
		l.addSite(list[0])
	}
	if len(l.entries) != maxEventLogEntries {
		t.Fatal("log not bounded")
	}
}
