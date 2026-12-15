// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFakeGenerationAndPortLimits(t *testing.T) {
	dir := t.TempDir()
	var v4, v6 []netip.Prefix
	for range fakeIPGenerations {
		c := config{}
		if err := c.nextFakePool(dir, false); err != nil {
			t.Fatal(err)
		}
		for pool, list := range map[string]*[]netip.Prefix{c.pool4(): &v4, c.pool6(): &v6} {
			p := netip.MustParsePrefix(pool)
			for _, prev := range *list {
				if p.Overlaps(prev) {
					t.Fatalf("generation reused: %s", pool)
				}
			}
			*list = append(*list, p)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "fakeip.generation"), []byte{9}, 0600); err != nil {
		t.Fatal(err)
	}
	c := config{HTTPPort: 8080, SOCKSPort: 1080}
	if c.nextFakePool(dir, false) == nil {
		t.Fatal("corrupt generation accepted")
	}
	access := sampleAccess(t)
	c = configWithAccess(c, access)
	for _, port := range []int{0, 80, 1023, 65536} {
		c.HTTPPort = port
		if c.validate() == nil {
			t.Fatal("invalid port", port)
		}
	}
}

func TestPinnedSmartIngressAndSettings(t *testing.T) {
	c := config{DoH: "https://dns.example.com/dns-query", DoHIP: "93.184.216.34", HTTPSProxy: "https://user:pass@dns.example.com:443", HTTPPort: 8080, SOCKSPort: 1080, DNSDomains: "test.example.com", LockLocalProxy: true, localSecret: newAccessID(), ExtraSniffPorts: []int{2053}, SniffTimeoutMS: 135}
	for _, strict := range []bool{false, true} {
		c.StrictSelected = strict
		raw, err := c.tunnelConfigWithAntigravity(0, true, 53129)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Inbounds []struct{ Users []map[string]string }
			Route    struct{ Rules []map[string]any }
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Inbounds) != 3 {
			t.Fatal("unexpected inbound")
		}
		for _, in := range cfg.Inbounds[:2] {
			if len(in.Users) != 1 || in.Users[0]["password"] != c.localSecret {
				t.Fatal("unauthenticated proxy")
			}
		}
		pinned, sniff, private, blocked := 0, false, false, false
		for _, rule := range cfg.Route.Rules {
			if rule["outbound"] == "smart-tcp" {
				if rule["override_address"] != c.DoHIP || rule["port"] != float64(443) {
					t.Fatal(rule)
				}
				pinned++
			}
			if rule["action"] == "sniff" && rule["timeout"] == "135ms" {
				sniff = true
			}
			if rule["outbound"] == "direct-private-dns" {
				private = true
			}
			if rule["network"] == "tcp" && rule["action"] == "reject" && rule["rule_set"] != nil {
				blocked = true
			}
		}
		if pinned != 2 || !sniff || private == strict || blocked != strict {
			t.Fatalf("strict=%t pinned=%d sniff=%t private=%t blocked=%t", strict, pinned, sniff, private, blocked)
		}
	}
	c.DownMbps = -1
	if c.validate() == nil {
		t.Fatal("negative bandwidth accepted")
	}
	c.DownMbps = 100
	c.ExtraSniffPorts = []int{65536}
	if c.validate() == nil {
		t.Fatal("bad sniff port accepted")
	}
}

func TestReviewAndExportGuestPolicy(t *testing.T) {
	guest := sampleAccess(t)
	guest.Server.Password = "guest-alex:" + strings.Repeat("x", 36)
	if err := guest.validate(); err != nil {
		t.Fatal(err)
	}
	preset, err := loadConfig(filepath.Join(t.TempDir(), "empty"))
	if err != nil {
		t.Fatal(err)
	}
	guest.DNSDomains = invitationDomains(preset.DNSDomains)
	guest.ProxyDomains = invitationDomains(preset.ProxyDomains)
	if _, err := reviewInvitation(guest); err != nil {
		t.Fatal("default invitation", err)
	}
	guest.ProxyDomains = "co.uk"
	if _, err := reviewInvitation(guest); err == nil {
		t.Fatal("public suffix accepted")
	}
	guest.ProxyDomains = "example.org"
	guest.Server.Password = "owner:" + strings.Repeat("x", 36)
	if _, err := reviewInvitation(guest); err == nil {
		t.Fatal("owner accepted")
	}
	next := configWithAccess(config{HTTP3Enabled: true}, guest)
	if !next.UDPEnabled || next.HTTP3Enabled {
		t.Fatal("profile inherited HTTP/3")
	}
}

func TestExpiredOwnerAccessOnlyForRepair(t *testing.T) {
	dir := t.TempDir()
	id := newAccessID()
	access := sampleAccessUntil(t, time.Now().Add(-time.Minute))
	access.Server.Password = "owner:" + strings.Repeat("x", 36)
	record := storedAccess{Connection: access, Invite: "opaque"}
	if err := writeStoredAccess(dir, id, record); err != nil {
		t.Fatal(err)
	}
	if _, err := loadStoredAccess(dir, id); !errors.Is(err, errCertificateExpired) {
		t.Fatalf("expired data access: %v", err)
	}
	if _, err := loadManagedOwner(dir, id); err != nil {
		t.Fatal(err)
	}
	record.Connection.Server.Password = "friend:" + strings.Repeat("x", 36)
	if err := writeStoredAccess(dir, id, record); err != nil {
		t.Fatal(err)
	}
	if _, err := loadManagedOwner(dir, id); !errors.Is(err, errCertificateExpired) {
		t.Fatal("expired guest authorized")
	}
}

func TestStatusAndRecoveryWhenStatisticsCannotBeSaved(t *testing.T) {
	s := &session{Context: t.Context()}
	a := controller{profile: t.TempDir(), worker: &tunWorker{}, run: s, config: config{AccessID: "test", Profiles: []keyProfileMeta{{ID: "test"}}}, trafficUnsavedRx: 8, state: dashboard{Phase: "ready", HealthWarning: relayUnavailable}}
	if state := a.status(); !state.Issue || state.MessageKind != msgKindWarning {
		t.Fatal("healthy after failed proxy probe")
	}
	calls := 0
	crash := retryableTunExit{errors.New("exited")}
	err := a.serveWithRecovery(s, func(*session) error { calls++; a.state.Phase = "ready"; return crash }, 0)
	if calls != 5 || err != crash || !a.state.StatsWarning || a.trafficUnsavedRx != 8 {
		t.Fatalf("calls=%d err=%v saved=%t", calls, err, !a.state.StatsWarning)
	}
}

func TestExactMigrationAndFutureVersion(t *testing.T) {
	base := config{ProxyDomains: strings.TrimSpace(proxyPreset)}
	next, err := decodeProfile([]byte("{\"dnsDomains\":\"example.net\",\"domains\":\"sub.example.net\"}"), base)
	if err != nil || !strings.Contains(next.ProxyDomains, "sub.example.net") {
		t.Fatalf("lost legacy child: %v", err)
	}
	if _, err := decodeProfile([]byte("{\"schemaVersion\":2}"), base); err == nil {
		t.Fatal("future schema silently rewritten")
	}
}

func TestBackupConsentIsPerProfile(t *testing.T) {
	first, second, third := newAccessID(), newAccessID(), newAccessID()
	c := config{AccessID: first, BackupAccessID: third, BackupAccess: &managedAccess{}, Profiles: []keyProfileMeta{{ID: third}}}
	saved := storedAccess{Connection: sampleAccess(t)}
	c.RouteCIDRs = []string{"8.8.8.8"}
	c.RouteProcesses = []string{"test.exe"}
	n := configWithSavedKey(c, second, saved)
	if len(n.RouteProcesses)+len(n.RouteCIDRs) != 0 {
		t.Fatal("custom routes inherited")
	}
	if n.BackupAccessID != "" || n.BackupAccess != nil {
		t.Fatal("unapproved server inherited")
	}
	saved.Preferences = &keyPreferences{BackupAccessID: third}
	if configWithSavedKey(c, second, saved).BackupAccessID != third {
		t.Fatal("saved backup preference lost")
	}
	c.Profiles = nil
	if configWithSavedKey(c, second, saved).BackupAccessID != "" {
		t.Fatal("deleted backup restored")
	}
}
func TestPolicyReceiptAndHashInputs(t *testing.T) {
	c := config{DoHIP: "93.184.216.34", DNSDomains: "example.net", UDPEnabled: true}
	var cache policyHashCache
	before := cache.current(c)
	if before == "" {
		t.Fatal("missing hash")
	}
	for _, bad := range []string{"", "0", "1 extra", "-1", "bad"} {
		if _, ok := parseAppliedMarker("NB-APPLIED "+before+" "+bad, before); ok {
			t.Fatal(bad)
		}
	}
	if v, ok := parseAppliedMarker("NB-APPLIED "+before+" 23", before); !ok || v != 23 {
		t.Fatal(v, ok)
	}
	c.ProxyDomains = "example.org"
	if cache.current(c) == before || cache.current(c) != c.fullVPSPolicyHash() {
		t.Fatal("stale policy hash")
	}
	c.UDPEnabled = false
	if cache.current(c) != c.fullVPSPolicyHash() {
		t.Fatal("cached UDP policy")
	}
}
func TestProxyPortAllowlistHasNoDirectFallback(t *testing.T) {
	c := config{DoH: "https://dns.example.com/dns-query", DoHIP: "93.184.216.34", HTTPSProxy: "https://user:pass@dns.example.com:443", HTTPPort: 8080, SOCKSPort: 1080, ProxyDomains: "example.org", AllowedTCPPorts: []int{443}, RouteProcesses: []string{"test.exe"}, RouteCIDRs: []string{"8.8.8.8"}}
	raw, err := c.tunnelConfig(0, false)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Route struct{ Rules []map[string]any }
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for i, r := range cfg.Route.Rules {
		if r["outbound"] != "vps-proxy" {
			continue
		}
		seen++
		if r["port"] == nil || i+1 >= len(cfg.Route.Rules) || cfg.Route.Rules[i+1]["action"] != "reject" {
			t.Fatal(r)
		}
	}
	if seen < 5 {
		t.Fatal(seen)
	}
	for _, prefix := range []string{"198.0.0.0/8", "172.0.0.0/8", "2001::/16"} {
		c.RouteCIDRs = []string{prefix}
		if _, _, err := c.validatedCustomRoutes(); err == nil {
			t.Fatal(prefix)
		}
	}
}

func TestDiscordRuleCanBeDisabled(t *testing.T) {
	c := configWithAccess(config{HTTPPort: 8080, SOCKSPort: 1080}, sampleAccess(t))
	c.DisableDiscordProcess = true
	raw, err := c.tunnelConfig(0, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Discord.exe") || !strings.Contains(string(raw), "discord.com") {
		t.Fatal("incorrect Discord routing")
	}
}

func TestGuestListSummaryValidation(t *testing.T) {
	summary, err := parseGuestSummary([]byte("welcome\n" + installerJSONBegin + "\n" +
		"{\"guests\":[{\"guest\":\"user-1\",\"expiresAt\":\"2026-12-10T18:35:00+03:00\",\"password\":\"hidden\"},{\"guest\":\"indefinite\"}]}" +
		"\n" + installerJSONEnd + "\n"))
	if err != nil || summary != "user-1   ·   2026-12-10 15:35 UTC\nindefinite   ·   ∞" {
		t.Fatal(summary, err)
	}
	if empty, err := parseGuestSummary([]byte("{\"guests\":[]}")); err != nil || empty != "—" {
		t.Fatal(empty, err)
	}
	for _, bad := range []string{"{}", "{\"guests\":null}", "{\"guests\":[{\"guest\":\"x\\ny\"}]}",
		"{\"guests\":[{\"guest\":\"guest\",\"expiresAt\":\"never\"}]}",
		"{\"guests\":[" + strings.Repeat("{\"guest\":\"g\"},", 64) + "{\"guest\":\"extra\"}]}"} {
		if _, err := parseGuestSummary([]byte(bad)); err == nil {
			t.Fatal("accepted malformed guest list")
		}
	}
}

func TestHealthReportsOnlyCurrentProbeFailures(t *testing.T) {
	h := connectionHealth{Adapter: healthOK, DNS: healthOK, TCP: healthOK, VPS: healthOK, UDP: healthDegraded}
	a := controller{state: dashboard{Phase: "ready", HealthWarning: "startup"}}
	a.setCheckResultLocked("temporary failure", msgKindWarning, h)
	for range 2 {
		s := a.status()
		if !s.Issue || s.HealthWarning != "startup "+udpRelayUnavailable {
			t.Fatal(s.HealthWarning)
		}
	}
	a.state.Health.UDP = healthOK
	if got := a.status().HealthWarning; got != "startup" {
		t.Fatal(got)
	}
	a.state.HealthWarning = ""
	if a.status().Issue {
		t.Fatal("stale UDP warning after recovery")
	}
	a.setCheckResultLocked("site returned HTTP 403", msgKindWarning, a.state.Health)
	if a.status().Issue || a.status().MessageKind != msgKindWarning {
		t.Fatal("site result should remain visible without flagging the tunnel")
	}
	a.setCheckResultLocked("direct HTTPS failed", msgKindError, a.state.Health)
	if a.status().HealthWarning != "direct HTTPS failed" {
		t.Fatal("manual-only failure lost")
	}
	a.setCheckResultLocked("success", msgKindSuccess, a.state.Health)
	if a.status().Issue {
		t.Fatal("stale manual error")
	}
}
