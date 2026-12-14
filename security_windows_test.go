// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kirpicheff/anyui"
)

func TestWorkerDirectoriesRequireAdministrativeDACL(t *testing.T) {
	dir, _, _, err := adminOnlySecurityDescriptor(true)
	if err != nil {
		t.Fatal(err)
	}
	if got := dir.String(); got != "O:BAD:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)" {
		t.Fatalf("unexpected runtime directory descriptor: %s", got)
	}
	file, _, _, err := adminOnlySecurityDescriptor(false)
	if err != nil {
		t.Fatal(err)
	}
	if got := file.String(); got != "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)" {
		t.Fatalf("unexpected runtime file descriptor: %s", got)
	}
}

func TestProxySnapshotIsRetriedAfterFailedRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy-flags.before")
	const saved = 3
	if err := writeFileAtomicSafe(path, []byte("3"), false); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("proxy update refused")
	current := uint32(directProxyFlags)
	writeError := refused
	flags := func(next *uint32) (uint32, error) {
		if next != nil {
			if writeError != nil {
				return current, writeError
			}
			current = *next
		}
		return current, nil
	}
	if err := restoreProxySnapshot(path, flags); !errors.Is(err, refused) {
		t.Fatalf("expected the first update to fail, got %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("snapshot was lost before recovery: %v", err)
	}
	writeError = nil
	if err := restoreProxySnapshot(path, flags); err != nil || current != saved {
		t.Fatalf("recovery left proxy flags at %d: %v", current, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recovered snapshot is still present: %v", err)
	}
}

func TestStageVerifiedBinariesPurgesHijackDLLAndRejectsTampering(t *testing.T) {
	sourceDir := t.TempDir()
	runtimeDir := t.TempDir()

	payload := []byte("verified-sing-box-fixture")
	sum := fmt.Sprintf("%x", sha256.Sum256(payload))
	if err := os.WriteFile(filepath.Join(sourceDir, "sing-box.exe"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	// Plant an attacker DLL in runtimeDir before staging.
	hijackPath := filepath.Join(runtimeDir, "dbghelp.dll")
	if err := os.WriteFile(hijackPath, []byte("malicious"), 0600); err != nil {
		t.Fatal(err)
	}

	files := []verifiedBinary{{name: "sing-box.exe", digest: sum}}
	if err := stageVerifiedBinaries(sourceDir, runtimeDir, files); err != nil {
		t.Fatalf("staging valid binary failed: %v", err)
	}
	if _, err := os.Stat(hijackPath); !os.IsNotExist(err) {
		t.Fatal("extraneous DLL was not purged from runtime directory")
	}
	staged, err := os.ReadFile(filepath.Join(runtimeDir, "sing-box.exe"))
	if err != nil || !bytes.Equal(staged, payload) {
		t.Fatalf("staged binary content mismatch: %v", err)
	}

	// Fast-path reuse should succeed even when sourceDir is empty if runtimeDir is valid.
	if err := stageVerifiedBinaries("", runtimeDir, files); err != nil {
		t.Fatalf("fast-path reuse failed: %v", err)
	}

	// Tampering with source binary must fail before writing anything to a fresh runtime dir.
	freshRuntime := t.TempDir()
	if err := os.WriteFile(filepath.Join(sourceDir, "sing-box.exe"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := stageVerifiedBinaries(sourceDir, freshRuntime, files); err == nil {
		t.Fatal("tampered binary was accepted by stageVerifiedBinaries")
	}
	if _, err := os.Stat(filepath.Join(freshRuntime, "sing-box.exe")); !os.IsNotExist(err) {
		t.Fatal("tampered binary must never be written into runtime directory")
	}
}

func TestCleanupStaleTunLogsOnlyRemovesTunLogs(t *testing.T) {
	dir := t.TempDir()
	tunLog := filepath.Join(dir, "tun-12345.log")
	keepFile := filepath.Join(dir, "client.json")
	if err := os.WriteFile(tunLog, []byte("log"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keepFile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	cleanupStaleTunLogs(dir)
	if _, err := os.Stat(tunLog); !os.IsNotExist(err) {
		t.Fatal("stale tun-*.log was not removed")
	}
	if _, err := os.Stat(keepFile); err != nil {
		t.Fatal("unrelated file was deleted")
	}
}

func TestExtractEntryEnforcesSizeLimitAndPreservesLicense(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "sample.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w1, err := zw.Create("wintun/LICENSE.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w1.Write([]byte("WireGuard Prebuilt Binaries License"))
	w2, err := zw.Create("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write(bytes.Repeat([]byte("A"), 2048))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()

	outDir := t.TempDir()
	if err := extractEntry(zr, outDir, "LICENSE.txt", "wintun/LICENSE.txt", "LICENSE-wintun.txt", 1<<20); err != nil {
		t.Fatalf("failed to preserve license: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "LICENSE-wintun.txt"))
	if err != nil || !strings.Contains(string(got), "WireGuard") {
		t.Fatalf("preserved license mismatch: %q, %v", got, err)
	}
	if err := extractEntry(zr, outDir, "big.bin", "", "big.bin", 1024); err == nil {
		t.Fatal("extractEntry must reject entries larger than maxSize")
	}
}

func TestProbeSelfHostRejectsTamperedBinariesBeforeLaunch(t *testing.T) {
	toolsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(toolsDir, singBox.file), []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolsDir, singBox.sidecar), []byte("fake"), 0600); err != nil {
		t.Fatal(err)
	}
	access := sampleAccess(t)
	c := configWithAccess(config{HTTPPort: 8080, SOCKSPort: 1080}, access)
	err := probeSelfHost(context.Background(), c, toolsDir)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 error, got %v", err)
	}
}

func TestTunnelConfigPrivacyRoutingAndPresets(t *testing.T) {
	// 1. Default DNS and Proxy presets must not overlap.
	dnsText, err := defaultDNSDomains()
	if err != nil {
		t.Fatal(err)
	}
	dnsList, err := domainRules(dnsText)
	if err != nil {
		t.Fatal(err)
	}
	proxyList, err := domainRules(proxyPreset)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range proxyList {
		if slices.Contains(dnsList, host) {
			t.Errorf("preset overlap between DNS and Proxy lists: %s", host)
		}
	}

	// 2. VPS mode: error log level, AAAA/HTTPS/SVCB suppression, no non-A leak for proxyDomains.
	vpsCfg := config{
		Transport:    "global",
		DoH:          "https://dns.example.com/dns-query",
		DoHIP:        "24.48.64.5",
		HTTPSProxy:   "https://user:secret@proxy.example.com",
		HTTPPort:     8080,
		SOCKSPort:    1080,
		DNSDomains:   "chatgpt.com",
		ProxyDomains: "youtube.com",
	}
	raw, err := vpsCfg.tunnelConfig(0, false)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["log"].(map[string]any)["level"] != "error" {
		t.Fatalf("expected VPS log level error, got %v", parsed["log"])
	}
	dnsRules := parsed["dns"].(map[string]any)["rules"].([]any)
	var hasProxySmartFallback, hasAAAASuppress, hasFirefoxCanaryBlock bool
	for _, r := range dnsRules {
		rule := r.(map[string]any)
		if rule["server"] == "smart" {
			if rs, ok := rule["rule_set"].([]any); ok && len(rs) == 1 && rs[0] == ruleSetProxy {
				hasProxySmartFallback = true
			}
		}
		if rule["action"] == "predefined" && rule["rcode"] == "NXDOMAIN" {
			if doms, ok := rule["domain"].([]any); ok && len(doms) == 1 && doms[0] == "use-application-dns.net" {
				hasFirefoxCanaryBlock = true
			}
		}
		if rule["action"] == "predefined" && rule["rcode"] == "NOERROR" {
			if qtypes, ok := rule["query_type"].([]any); ok {
				for _, q := range qtypes {
					if q == "AAAA" {
						hasAAAASuppress = true
					}
				}
			}
		}
	}
	if !hasProxySmartFallback {
		t.Fatal("VPS mode must route non-A/AAAA queries for proxyDomains to encrypted smart DNS")
	}
	if !hasAAAASuppress {
		t.Fatal("VPS mode on IPv4-only must suppress AAAA for fakeDomains")
	}
	if !hasFirefoxCanaryBlock {
		t.Fatal("VPS mode must answer NXDOMAIN for Firefox DoH canary use-application-dns.net")
	}

	// 3. Self-Hosted mode: error log level + Telegram IPv6 CIDRs rejected locally.
	access := sampleAccess(t)
	shCfg := config{
		Access:       &access,
		HTTPPort:     8080,
		SOCKSPort:    1080,
		UDPEnabled:   true,
		DNSDomains:   "chatgpt.com",
		ProxyDomains: "telegram.org",
	}
	shRaw, err := shCfg.tunnelConfig(0, true)
	if err != nil {
		t.Fatal(err)
	}
	var shParsed map[string]any
	if err := json.Unmarshal(shRaw, &shParsed); err != nil {
		t.Fatal(err)
	}
	if shParsed["log"].(map[string]any)["level"] != "error" {
		t.Fatalf("expected Self-Hosted log level error, got %v", shParsed["log"])
	}
	var sawV4Route, sawV6Reject bool
	for _, r := range shParsed["route"].(map[string]any)["rules"].([]any) {
		rule := r.(map[string]any)
		cidrs, ok := rule["ip_cidr"].([]any)
		if !ok {
			continue
		}
		for _, c := range cidrs {
			s := c.(string)
			if slices.Contains(lanBypassCIDRs, s) || s == "198.18.0.0/15" || s == "2001:2::/48" {
				continue
			}
			if strings.Contains(s, ":") {
				if rule["action"] != "reject" {
					t.Fatalf("Self-Hosted must locally reject Telegram IPv6 CIDR %s, got action %v", s, rule["action"])
				}
				sawV6Reject = true
			} else if rule["outbound"] == selfHostOutboundTag {
				sawV4Route = true
			}
		}
	}
	if !sawV4Route || !sawV6Reject {
		t.Fatalf("expected both Telegram IPv4 route (%v) and IPv6 local reject (%v)", sawV4Route, sawV6Reject)
	}
}

func TestConfirmationWordsLocalized(t *testing.T) {
	for _, ok := range []string{"ПЕРЕУСТАНОВИТЬ", "REINSTALL", " REINSTALL "} {
		if !isReinstallConfirmation(ok) {
			t.Errorf("expected reinstall confirmation to accept %q", ok)
		}
	}
	for _, bad := range []string{"", "reinstall", "yes", "DELETE"} {
		if isReinstallConfirmation(bad) {
			t.Errorf("expected reinstall confirmation to reject %q", bad)
		}
	}
	for _, ok := range []string{"УДАЛИТЬ", "DELETE", " DELETE "} {
		if !isRemoveConfirmation(ok) {
			t.Errorf("expected remove confirmation to accept %q", ok)
		}
	}
	for _, bad := range []string{"", "delete", "yes", "REINSTALL"} {
		if isRemoveConfirmation(bad) {
			t.Errorf("expected remove confirmation to reject %q", bad)
		}
	}
}

func TestWelcomeCalloutDismissAndRevokeNavigation(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "client.json")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	a := newController(cfg, path, work)
	defer a.close()
	logo, err := decodeDesktopLogo()
	if err != nil {
		t.Fatal(err)
	}
	d := &desktop{
		controller:  a,
		logo:        logo,
		frameless:   true,
		message:     "Test welcome banner",
		preferences: appPreferences{KeepInTray: true, Language: langEN},
	}
	if err := d.loadProfile(); err != nil {
		t.Fatal(err)
	}
	d.home()
	regular, bold, mono := anyui.DefaultTestFonts()
	strs := anyuiStringsFor(langEN)
	h, err := anyui.NewHeadless(anyui.Config{
		Width: 820, Height: 580, Theme: desktopTheme(), Strings: &strs,
		Frameless: true, FontRegular: regular, FontBold: bold, FontMono: mono,
	}, d.draw)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	d.app = h.App()

	pressID := func(id string) {
		t.Helper()
		h.Step()
		for _, focus := range h.FocusOrder() {
			if focus == id || strings.HasSuffix(focus, ":"+id) {
				h.InjectFocus(focus)
				h.InjectKey(anyui.KeyEnter, anyui.Modifiers{})
				h.Step()
				return
			}
		}
		t.Fatalf("missing control %q in %v", id, h.FocusOrder())
	}

	pressID("dismiss-welcome-msg")
	if d.message != "" {
		t.Fatalf("clicking dismiss-welcome-msg did not clear message: %q", d.message)
	}

	// Verify Self-Hosted owner can open revoke guest key flow from pageShare.
	d.view.NeedsSetup = false
	d.view.CanShare = true
	d.view.PresetHost = "24.48.64.5"
	d.view.RelayPort = 443
	d.draft.AccessID = "demo"
	d.openSetup(pageShare)
	pressID("revoke-share")
	if d.page != pageRevoke {
		t.Fatalf("expected pageRevoke, got %q", d.page)
	}
	pressID("back")
	if d.page != pageShare {
		t.Fatalf("expected back from pageRevoke to reach pageShare, got %q", d.page)
	}
}
