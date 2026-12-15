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
	for range 4 {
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
