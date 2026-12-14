// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kirpicheff/anyui"
)

func TestAuditKeepFullVPSAndProtectPreset(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "test.json")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DoH = "https://dns.test/dns-query"
	cfg.DoHIP = "1.1.1.1"
	if err := saveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	a := newController(cfg, path, work)
	defer a.close()
	a.preset = "https://stub:placeholder@proxy.test"
	if err := a.storeAccessWithName(a.config, storedAccess{Connection: sampleAccess(t)}, "New", true); err != nil {
		t.Fatal(err)
	}
	got, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.HTTPSProxy != "" || got.AccessID != "" || got.DoH != cfg.DoH || len(got.Profiles) != 1 || a.config.HTTPSProxy != a.preset {
		t.Fatal("adding a key changed the active VPS or serialized its protected preset")
	}
}

func TestAuditDomainLimitsAndPrivacy(t *testing.T) {
	for _, text := range []string{"", "# comment", "example.test", "*.example.test"} {
		exact, suffix, err := parseDomainRules(text)
		if err != nil || exact == nil || suffix == nil {
			t.Errorf("publication must encode both lists as JSON arrays for %q", text)
		}
		rules, err := domainRules(text)
		if err != nil || rules == nil {
			t.Errorf("proxy list must be iterable for %q", text)
		}
	}
	for _, bad := range []string{"**.example.test", "*.example.test..", "a.-example.test", "127.0.0.1", "K.example.test", "https://secret:private@host.test", strings.Repeat("x", 64) + ".test"} {
		if _, _, err := parseDomainRules("# heading\n" + bad); err == nil || strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), "2") {
			t.Errorf("expected redacted line number for invalid input %q", bad)
		}
	}
	path := filepath.Join(t.TempDir(), "huge.json")
	if err := os.WriteFile(path, []byte("{}"+strings.Repeat(" ", maxProfileBytes)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("oversized profile accepted")
	}
	if _, err := decodeProfile([]byte("{\"dnsDomains\":\""+strings.Repeat("x", maxDomainBytes+1)+"\"}"), config{}); err == nil {
		t.Fatal("oversized list accepted")
	}
}

func FuzzRoutingProfileJSON(f *testing.F) {
	for _, data := range []string{"null", "{", string(exampleConfig), "{\"domains\":\"custom.test\\nsub.custom.test\"}", "{\"dnsDomains\":\"# Group\\n*.docs.test\",\"proxyDomains\":\"\"}", "\ufeff{\"domains\":\"\"}", "{\"profiles\":[{}]}"} {
		f.Add([]byte(data))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxProfileBytes {
			return
		}
		initial := config{ProxyDomains: strings.TrimSpace(proxyPreset)}
		c, err := decodeProfile(data, initial)
		if err != nil {
			return
		}
		if len(c.DNSDomains) > maxDomainBytes || len(c.ProxyDomains) > maxDomainBytes || c.Transport != "global" || !c.DNSEnabled {
			t.Fatal("invalid decoded config")
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		reloaded, err := decodeProfile(raw, initial)
		if err != nil || reloaded.DNSDomains != c.DNSDomains || reloaded.ProxyDomains != c.ProxyDomains || !slices.Equal(reloaded.Profiles, c.Profiles) {
			t.Fatal("profile JSON round trip changed routing or key metadata")
		}
	})
}

func FuzzDomainWildcardAndGroups(f *testing.F) {
	for _, s := range []string{"", "A.example.\r\n*.a.example.\na.example", "# Группа\n*.example.com\n# Two\nb.test\n# Группа\nc.test", "abc", "1.2.3.4", "**.test", strings.Repeat("x", 64) + ".test", string(proxyPreset)} {
		f.Add(s)
	}
	label := regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
	f.Fuzz(func(t *testing.T, raw string) {
		exact, suffix, err := parseDomainRules(raw)
		all, flatErr := domainRules(raw)
		if (err == nil) != (flatErr == nil) {
			t.Fatal("parsers disagree")
		}
		if err != nil {
			return
		}
		union := map[string]bool{}
		for _, part := range [][]string{exact, suffix, all} {
			seen := map[string]bool{}
			for _, name := range part {
				if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil || seen[name] {
					t.Fatal("bad or repeated domain")
				}
				for s := range strings.SplitSeq(name, ".") {
					if !label.MatchString(s) {
						t.Fatal("invalid label")
					}
				}
				seen[name], union[name] = true, true
			}
		}
		if len(union) != len(all) {
			t.Fatal("merged rules lost a name")
		}
		e := newDomainEditor(groupDomains(raw, nil))
		rendered := e.list()
		if len(rendered) > maxDomainBytes {
			return
		}
		gotExact, gotSuffix, err := parseDomainRules(rendered)
		slices.Sort(exact)
		slices.Sort(suffix)
		slices.Sort(gotExact)
		slices.Sort(gotSuffix)
		if err != nil || !slices.Equal(exact, gotExact) || !slices.Equal(suffix, gotSuffix) {
			t.Fatal("editor changed wildcard or exact rules")
		}
	})
}

func BenchmarkDomainLists2000(b *testing.B) {
	var lines strings.Builder
	for i := 0; i < 2000; i++ {
		if i%20 == 0 {
			fmt.Fprintf(&lines, "# Group %d\n", i/20)
		}
		if i%2 == 0 {
			lines.WriteString("*.")
		}
		fmt.Fprintf(&lines, "d%d.test\n", i)
	}
	raw := lines.String()
	b.Run("parse", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			exact, suffix, err := parseDomainRules(raw)
			if err != nil || len(exact) != 1000 || len(suffix) != 1000 {
				b.Fatal("bad split", err)
			}
		}
	})
	b.Run("edit", func(b *testing.B) {
		editor := newDomainEditor(groupDomains(raw, nil))
		if editor.totalDomains() != 2000 {
			b.Fatal("missing rules")
		}
		b.ReportAllocs()
		for b.Loop() {
			editor.groups[0].invalidateCache()
			editor.invalidateTotal()
			if editor.totalDomains() != 2000 || editor.list() == "" {
				b.Fatal("missing draft")
			}
		}
	})
}

func TestAuditProfileSwitchRoundTrip(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "мой профиль.json")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	a := newController(cfg, path, work)
	defer a.close()
	first, second := sampleAccess(t), sampleAccess(t)
	second.Server.Port = 9443
	if err := a.storeAccessWithName(a.config, storedAccess{Connection: first}, "Первый", false); err != nil {
		t.Fatal(err)
	}
	id1 := a.config.AccessID
	changed := a.config
	changed.DNSDomains = "# Docs\n*.docs.test"
	changed.ProxyDomains = ""
	changed.UDPEnabled = false
	changed.HTTP3Enabled = true
	if err := a.save(changed); err != nil {
		t.Fatal(err)
	}
	if err := a.storeAccessWithName(a.config, storedAccess{Connection: second}, "Second", false); err != nil {
		t.Fatal(err)
	}
	id2 := a.config.AccessID
	if err := a.switchProfile(id1); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		c, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if c.AccessID != id1 || c.DNSDomains != changed.DNSDomains || c.ProxyDomains != "" || c.UDPEnabled || !c.HTTP3Enabled {
			t.Error("switching profiles discarded saved rules or protocol settings")
		}
	}
	check()
	if err := a.switchProfile(id2); err != nil {
		t.Fatal(err)
	}
	if a.config.DNSDomains != second.DNSDomains || a.config.ProxyDomains != second.ProxyDomains {
		t.Error("wrong rules in second profile")
	}
	if _, err := a.deleteProfileLocked(id2); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestAuditProfileCorruptionPreserved(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "test.json")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	a := newController(cfg, path, work)
	defer a.close()
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.storeAccess(cfg, storedAccess{Connection: sampleAccess(t)}); err == nil {
		t.Error("import overwrote corrupt profile")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "{" {
		t.Error("original config changed")
	}
	if err := os.WriteFile(path, []byte("null"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Error("null is not a profile")
	}
}

func TestAuditDraftAndLocalization(t *testing.T) {
	d := desktop{page: pageServer, routingDirty: true, preferences: appPreferences{Language: langEN}}
	d.switchToProfile("unused")
	d.openSetup(pageKey)
	d.openDeleteKeyConfirm("unused", "Example", false)
	if !d.routingDirty || d.page != pageServer || d.hasModalOpen() || len(d.toasts) != 1 || d.toasts[0].text != stringsEN.SaveOrRevertFirst {
		t.Fatal("profile actions must preserve the draft and explain why")
	}
	for ru, en := range map[string]string{
		"Соединение прервано. Восстанавливаем подключение…": "Connection interrupted. Reconnecting…",
		"не удалось сохранить статистику: test":             "Could not save traffic statistics: test",
		"управление процессом SSH: test":                    "SSH process management: test",
		"список DNS: некорректный домен в строке 2":         "DNS list: Invalid domain on line 2",
		"список Proxy: список доменов слишком длинный":      "Proxy list: Domain list exceeds 32 KiB.",
		"Ключ «Имя» добавлен.":                              "Added key “Имя”.",
		"Выбран ключ «Test».":                               "Selected key “Test”.",
		"Получаем отпечаток ключа хоста SSH…":               "Retrieving the SSH host key fingerprint…",
	} {
		if got := localizeBackendMessage(langEN, ru); got != en || localizeBackendMessage(langRU, ru) != ru {
			t.Errorf("translation error for %q, got %q", ru, got)
		}
	}
	if anyuiStringsFor(langRU).LogTail == anyuiStringsFor(langEN).LogTail {
		t.Fatal("untranslated log control")
	}
}

func TestAuditRoutingMinimumWindowDPI(t *testing.T) {
	for _, lang := range []string{langRU, langEN} {
		for _, scale := range []float32{1, 1.25, 1.5, 1.75, 2} {
			t.Run(fmt.Sprintf("%s-%.2f", lang, scale), func(t *testing.T) {
				d := &desktop{page: pageRouting, frameless: true, routingTab: "dns", preferences: appPreferences{Language: lang}, routingDirty: true}
				d.dns = newDomainEditor(groupDomains("# Example\n*.example.com", nil))
				regular, bold, mono := anyui.DefaultTestFonts()
				strs := anyuiStringsFor(lang)
				h, err := anyui.NewHeadless(anyui.Config{Width: int(minWindowWidth * scale), Height: int(minWindowHeight * scale), Theme: desktopTheme(),
					Strings: &strs, Frameless: true, FontRegular: regular, FontBold: bold, FontMono: mono}, d.draw)
				if err != nil {
					t.Fatal(err)
				}
				defer h.Close()
				h.SetScale(scale)
				d.app = h.App()
				d.clock = h.Time
				h.Step()
				for _, want := range []string{"tab-proxy", "new-service", "add", "revert-routes", "save"} {
					if !slices.Contains(h.FocusOrder(), want) {
						t.Fatalf("missing %s at minimum window: %v", want, h.FocusOrder())
					}
				}
				d.routingCompactDetail = true
				h.Step()
				for _, want := range []string{"dns/Example/domains", "dns/Example/routing-back", "save"} {
					if !slices.Contains(h.FocusOrder(), want) {
						t.Fatalf("missing %s in detail: %v", want, h.FocusOrder())
					}
				}
			})
		}
	}
}

func TestAuditCompactEmptyAndFilteredRouting(t *testing.T) {
	d := &desktop{page: pageRouting, routingTab: "dns", preferences: appPreferences{Language: langEN}}
	regular, bold, mono := anyui.DefaultTestFonts()
	h, err := anyui.NewHeadless(anyui.Config{Width: 410, Height: 720, Theme: desktopTheme(),
		FontRegular: regular, FontBold: bold, FontMono: mono}, d.draw)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	d.app = h.App()
	d.clock = h.Time
	d.routingQuery = "does-not-exist"
	d.dns.name = "New"
	h.Step()
	for _, id := range h.FocusOrder() {
		if id == "add" || strings.HasSuffix(id, ":add") {
			h.InjectFocus(id)
			h.InjectKey(anyui.KeyEnter, anyui.Modifiers{})
			h.Step()
			if !d.routingCompactDetail || d.routingSelectedName != "New" || d.routingQuery != "" {
				t.Fatal("new group missing or hidden by stale filter")
			}
			d.navigateBack()
			if d.routingCompactDetail {
				t.Fatal("back failed to leave routing detail")
			}
			return
		}
	}
	t.Fatalf("no Add control in empty list: %v", h.FocusOrder())
}
