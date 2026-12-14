// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestSanitizedSystemEnvStripsUserOverrides(t *testing.T) {
	t.Setenv("COR_ENABLE_PROFILING", "1")
	t.Setenv("DOTNET_STARTUP_HOOKS", "evil.dll")
	t.Setenv("NETBRIDGE_TEST_UNTRUSTED", "injected")
	env, err := sanitizedSystemEnv("CUSTOM_KEY=custom_val")
	if err != nil {
		t.Fatalf("sanitizedSystemEnv failed: %v", err)
	}
	foundCustom := false
	foundPath := false
	for _, entry := range env {
		upper := strings.ToUpper(entry)
		for _, forbidden := range []string{"COR_ENABLE_PROFILING=", "DOTNET_STARTUP_HOOKS=", "NETBRIDGE_TEST_UNTRUSTED="} {
			if strings.HasPrefix(upper, forbidden) {
				t.Fatalf("untrusted env variable leaked into sanitized env: %q", entry)
			}
		}
		if entry == "CUSTOM_KEY=custom_val" {
			foundCustom = true
		}
		if strings.HasPrefix(upper, "PATH=") {
			foundPath = true
			if !strings.Contains(upper, "SYSTEM32") {
				t.Fatalf("sanitized PATH missing System32: %q", entry)
			}
		}
	}
	if !foundCustom || !foundPath {
		t.Fatalf("expected custom entry (%v) and sanitized PATH (%v)", foundCustom, foundPath)
	}
}

func TestUntrustedPortableDirRejectsTempAndDownloadsSubdirs(t *testing.T) {
	tempSub := filepath.Join(os.TempDir(), "NetBridge-extract-nested", "bin")
	if !isUntrustedPortableDir(tempSub) {
		t.Fatalf("expected nested temp directory %q to be untrusted", tempSub)
	}
	if dl, err := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0); err == nil && dl != "" {
		if !isUntrustedPortableDir(filepath.Join(dl, "NetBridge-portable")) {
			t.Fatalf("expected nested Downloads subdirectory to be untrusted")
		}
	}
	if !isUntrustedPortableDir("") {
		t.Fatal("expected empty dir to be untrusted")
	}
	if sysDir, err := windows.GetSystemDirectory(); err == nil && sysDir != "" {
		if isUntrustedPortableDir(sysDir) {
			t.Fatalf("did not expect system directory %q to be marked untrusted", sysDir)
		}
	}
}

func TestPortableDirComparisonWithShortAliasAndMissingTail(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Long name for temporary directory")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 32768)
	n, err := windows.GetShortPathName(p, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) >= len(buf) {
		t.Fatalf("GetShortPathName: %d, %v", n, err)
	}
	short := windows.UTF16ToString(buf[:n])
	if got, want := normalizePathForCompare(filepath.Join(short, "not created", "bin")), filepath.Join(normalizePathForCompare(dir), "not created", "bin"); got != want {
		t.Fatalf("inconsistent path normalization %q, want %q", got, want)
	}
}

func TestSafeRemoveSubtreeAndQuarantine(t *testing.T) {
	base := t.TempDir()
	nested := filepath.Join(base, "sub", "deep")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(nested, "data.txt")
	if err := os.WriteFile(file, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safeQuarantineSnapshot(file); err != nil {
		t.Fatalf("safeQuarantineSnapshot failed: %v", err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("expected original file to be moved to quarantine, got err=%v", err)
	}
	matches, _ := filepath.Glob(filepath.Join(nested, "data.txt.corrupt-*"))
	if len(matches) != 1 {
		t.Fatalf("expected 1 quarantined file, got %d", len(matches))
	}
	if err := safeRemoveSubtree(base, "sub"); err != nil {
		t.Fatalf("safeRemoveSubtree failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "sub")); !os.IsNotExist(err) {
		t.Fatalf("expected subtree to be removed, got err=%v", err)
	}
	if err := safeRemoveSubtree(base, `..\escape`); err == nil {
		t.Fatal("expected path traversal rejection in safeRemoveSubtree")
	}
}

func TestValidDomainHostRejectsNumericTLDs(t *testing.T) {
	for _, bad := range []string{"1.2.3", "01.02.03.04", "127.0.0.1", "example..com", "localhost", "a.123"} {
		if validDomainHost(bad) {
			t.Errorf("validDomainHost(%q) unexpectedly returned true", bad)
		}
	}
	for _, good := range []string{"example.com", "123.example.com", "xn--p1ai.ru", "sub.a-b.co"} {
		if !validDomainHost(good) {
			t.Errorf("validDomainHost(%q) unexpectedly returned false", good)
		}
	}
}

func TestDPAPIEntropyRoundTripAndLegacyFallback(t *testing.T) {
	dir := t.TempDir()
	id := "0123456789abcdef0123456789abcdef"
	stored := storedAccess{Connection: sampleAccess(t)}
	if err := writeStoredAccess(dir, id, stored); err != nil {
		t.Fatalf("writeStoredAccess failed: %v", err)
	}
	got, err := loadStoredAccess(dir, id)
	if err != nil {
		t.Fatalf("loadStoredAccess failed: %v", err)
	}
	if got.Connection.Server.Password != stored.Connection.Server.Password {
		t.Fatalf("roundtrip password mismatch")
	}

	// Verify legacy DPAPI blob (encrypted without optional entropy) still decrypts transparently.
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	input := windows.DataBlob{Size: uint32(len(raw)), Data: &raw[0]}
	var output windows.DataBlob
	if err := windows.CryptProtectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output); err != nil {
		t.Fatalf("CryptProtectData legacy failed: %v", err)
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(output.Data))))
	legacyID := "fedcba9876543210fedcba9876543210"
	legacyPath := filepath.Join(dir, "keys", legacyID+".dpapi")
	encoded := base64.StdEncoding.EncodeToString(unsafe.Slice(output.Data, output.Size))
	if err := os.WriteFile(legacyPath, []byte(encoded), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyGot, err := loadStoredAccess(dir, legacyID)
	if err != nil {
		t.Fatalf("legacy DPAPI fallback failed: %v", err)
	}
	if legacyGot.Connection.Server.Server != stored.Connection.Server.Server {
		t.Fatalf("unexpected legacy server: %q", legacyGot.Connection.Server.Server)
	}
}

func TestLimitedInstallerOutputPreservesTailJSON(t *testing.T) {
	var out limitedInstallerOutput
	noise := strings.Repeat("installer-progress-line-0123456789\n", 3000) // > 100 KiB
	frame := "__NETBRIDGE_JSON_BEGIN__\n{\"ok\":true,\"port\":9443}\n__NETBRIDGE_JSON_END__\n"
	if _, err := out.Write([]byte(noise)); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Write([]byte(frame)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if len(got) > maxInstallerOutputBytes {
		t.Fatalf("tail buffer exceeded limit: %d > %d", len(got), maxInstallerOutputBytes)
	}
	if !strings.Contains(got, frame) {
		t.Fatalf("tail JSON frame lost in ring buffer: tail=%q", got[max(0, len(got)-120):])
	}
}

func TestSanitizeErrorDetailRedactsJSONPassword(t *testing.T) {
	raw := `dial error: {"password":"super-secret-value","user":"owner"} password=another_secret https://u:p@203.0.113.10:443/path`
	cleaned := sanitizeErrorDetail(raw)
	for _, secret := range []string{"super-secret-value", "another_secret", "u:p@"} {
		if strings.Contains(cleaned, secret) {
			t.Fatalf("sanitizeErrorDetail leaked %q in %q", secret, cleaned)
		}
	}
}

func TestRoutingFixesDiscordGatingNoDropAndExactAntigravity(t *testing.T) {
	access := sampleAccess(t)
	// 1) Self-Hosted without Discord domains and with UDP disabled.
	cfgNoDiscord := config{
		UDPEnabled:   false,
		ProxyDomains: "example.com\n*.openai.com\nchat.telegram.org\n",
		Access:       &access,
	}
	data, err := cfgNoDiscord.selfHostedTunnelConfig(0, false, 0, filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatalf("selfHostedTunnelConfig failed: %v", err)
	}
	text := string(data)
	if strings.Contains(text, "Discord.exe") {
		t.Fatal("discordProcesses rule must not be emitted when Discord domains are not configured")
	}
	if !strings.Contains(text, `"no_drop":true`) {
		t.Fatal("expected reject rules to set no_drop: true")
	}

	// 2) Self-Hosted with Discord enabled and UDP enabled must emit Discord process rule.
	cfgWithDiscord := cfgNoDiscord
	cfgWithDiscord.UDPEnabled = true
	cfgWithDiscord.ProxyDomains = "discord.com\n*.discord.gg\n"
	data2, err := cfgWithDiscord.selfHostedTunnelConfig(0, false, 0, filepath.Join(t.TempDir(), "cache2.db"))
	if err != nil {
		t.Fatalf("selfHostedTunnelConfig (Discord) failed: %v", err)
	}
	if !strings.Contains(string(data2), "Discord.exe") {
		t.Fatal("expected discordProcesses UDP rule when Discord domains are configured")
	}

	// 3) Full VPS exact vs suffix matching for Antigravity and case-insensitive DoH hostname.
	exactOnly, suffixOnly, err := parseDomainRules("daily-cloudcode-pa.googleapis.com\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := selectedAntigravityHostsExactSuffix(exactOnly, suffixOnly, nil); len(got) != 1 || got[0] != "daily-cloudcode-pa.googleapis.com" {
		t.Fatalf("expected exact Antigravity match only, got %v", got)
	}
	nonMatchExact, nonMatchSuffix, err := parseDomainRules("other.googleapis.com\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := selectedAntigravityHostsExactSuffix(nonMatchExact, nonMatchSuffix, nil); len(got) != 0 {
		t.Fatalf("unrelated googleapis.com host must not trigger Antigravity proxy, got %v", got)
	}
	fullCfg := config{
		Transport:  "naive",
		HTTPPort:   10808,
		SOCKSPort:  10809,
		DNSEnabled: true,
		DoH:        "https://DNS.EXAMPLE.COM/dns-query",
		DoHIP:      "24.48.64.5",
		HTTPSProxy: "https://user:pass@dns.example.com:443",
		DNSDomains: "*.youtube.com\n",
	}
	fullJSON, err := fullCfg.tunnelConfig(0, false)
	if err != nil {
		t.Fatalf("tunnelConfig with mixed-case DoH host failed: %v", err)
	}
	if !strings.Contains(string(fullJSON), `"server":"24.48.64.5"`) {
		t.Fatalf("expected case-insensitive DoH/proxy host match to pin proxy server IP to DoHIP")
	}
}

func TestDesktopUIStateDiffLocalizationAndModalFocus(t *testing.T) {
	a := dashboard{Phase: "ready", Message: "ok", ConnectedAt: time.Now().Format(time.RFC3339), SessionRx: 100, SessionTx: 200, RateRx: 10, RateTx: 20, TotalRx: 300, TotalTx: 400}
	b := a
	b.SessionRx = 999999
	b.SessionTx = 888888
	b.RateRx = 12345
	b.RateTx = 6789
	b.TotalRx = 9999999
	b.TotalTx = 8888888
	if !dashboardNonTrafficEqual(a, b) {
		t.Fatal("dashboardNonTrafficEqual should ignore traffic-only deltas")
	}
	c := a
	c.Phase = "stopping"
	if dashboardNonTrafficEqual(a, c) {
		t.Fatal("dashboardNonTrafficEqual must detect phase transitions")
	}

	if got := displayGroupName(&stringsEN, "ChatGPT и Codex"); got != "ChatGPT & Codex" {
		t.Fatalf("expected EN group name, got %q", got)
	}
	if got := displayGroupName(&stringsEN, "Claude и Claude Code"); got != "Claude & Claude Code" {
		t.Fatalf("expected EN group name, got %q", got)
	}
	if got := displayGroupName(&stringsEN, "Gemini и Antigravity"); got != "Gemini & Antigravity" {
		t.Fatalf("expected EN group name, got %q", got)
	}
	if got := displayGroupName(&stringsRU, "ChatGPT и Codex"); got != "ChatGPT и Codex" {
		t.Fatalf("expected RU group name unchanged, got %q", got)
	}

	// Recursive EN translation of nested backend errors.
	nested := "не удалось запустить TUN: процесс TUN завершился до подключения"
	tr := translateBackendDetail(nested, 0)
	if tr != "Could not start TUN: TUN worker process exited before connecting." {
		t.Fatalf("nested backend translation incomplete: %q", tr)
	}
	for _, ruSample := range []string{
		"введите ПЕРЕУСТАНОВИТЬ или REINSTALL для подтверждения",
		"введите УДАЛИТЬ или DELETE для подтверждения",
		"Подтвердите запуск сетевого адаптера в Windows",
		"отключите NetBridge и дождитесь завершения текущей операции",
	} {
		out := translateBackendDetail(ruSample, 0)
		if out == ruSample {
			t.Errorf("missing EN translation for active backend message: %q", ruSample)
		}
	}

	d := &desktop{}
	if id := d.defaultModalFocusID(); id != "" {
		t.Fatalf("expected empty focus ID when no modal open, got %q", id)
	}
	d.confirmQuitOpen = true
	if id := d.defaultModalFocusID(); id != "modal-quit-cancel" {
		t.Fatalf("expected modal-quit-cancel, got %q", id)
	}
	d.confirmQuitOpen = false
	d.confirmDeleteKeyOpen = true
	if id := d.defaultModalFocusID(); id != "modal-delkey-cancel" {
		t.Fatalf("expected modal-delkey-cancel, got %q", id)
	}
}

func TestReadSelfHostRejectsInvalidRequestIPOnEmptyJSONIP(t *testing.T) {
	// Regression test for FuzzInstallerAddressAndReply crasher: invalid request.IP
	// used to yield empty ip == "" matching omitted "ip" in JSON reply.
	req := selfHostRequest{IP: "1.1.1\x0e1", SSHPort: 22, RelayPort: 0}
	if _, err := readSelfHostInstallation(req, []byte(`{"kind":"new"}`)); err == nil {
		t.Fatal("readSelfHostInstallation accepted invalid request IP with empty reply IP")
	}
	if _, err := readSelfHostProfiles(req, []byte(`{"owner":{"password":"owner:x"},"friend":{"password":"friend:y"}}`)); err == nil {
		t.Fatal("readSelfHostProfiles accepted invalid request IP / port 0")
	}
	// Also reject non-hex 64-byte certificateSha256 for managed installs.
	validReq := selfHostRequest{IP: "24.48.64.5", SSHPort: 22, RelayPort: 9443}
	badHash := `{"kind":"managed","ip":"24.48.64.5","port":9443,"certificateSha256":"` + strings.Repeat("Z", 64) + `"}`
	if _, err := readSelfHostInstallation(validReq, []byte(badHash)); err == nil {
		t.Fatal("readSelfHostInstallation accepted non-hex certificateSha256")
	}
}

func FuzzCollectDomainRules(f *testing.F) {
	f.Add("example.com\n*.discord.gg\n# comment\n1.2.3\n")
	f.Add("https://sub.example.org/path\nfoo..bar\n")
	f.Add(strings.Repeat("a.", 150) + "com")
	f.Fuzz(func(t *testing.T, raw string) {
		exact, suffix, err := parseDomainRules(raw)
		if err != nil {
			return
		}
		for _, host := range exact {
			if !validDomainHost(host) {
				t.Fatalf("accepted invalid exact host %q", host)
			}
		}
		for _, host := range suffix {
			if !validDomainHost(host) {
				t.Fatalf("accepted invalid suffix host %q", host)
			}
		}
	})
}

func FuzzProfileConfigJSON(f *testing.F) {
	f.Add(`{"tun":true,"udpEnabled":true,"proxyDomains":"example.com\n"}`)
	f.Add(`{"accessId":"bad/../id","profiles":[{"id":"abc","name":"x"}]}`)
	f.Add(`null`)
	f.Fuzz(func(t *testing.T, raw string) {
		var cfg config
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return
		}
		_, _, _ = parseDomainRules(cfg.ProxyDomains)
		_, _, _ = parseDomainRules(cfg.DNSDomains)
		_ = cfg.findProfile(cfg.AccessID)
	})
}

func FuzzSanitizeErrorDetail(f *testing.F) {
	f.Add(`{"password":"secret"}`)
	f.Add(`https://alice:secret123@203.0.113.10:443/path`)
	f.Add(`password=topsecret token=abc`)
	f.Fuzz(func(t *testing.T, raw string) {
		_ = sanitizeErrorDetail(raw)
	})
}
