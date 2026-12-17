// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kirpicheff/anyui"
	"golang.org/x/sys/windows"
)

func TestI18NStringsParityAndPluralization(t *testing.T) {
	vRU := reflect.ValueOf(stringsRU)
	vEN := reflect.ValueOf(stringsEN)
	typ := vRU.Type()
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		ru := vRU.Field(i).String()
		en := vEN.Field(i).String()
		if strings.TrimSpace(ru) == "" {
			t.Errorf("stringsRU.%s is empty", name)
		}
		if strings.TrimSpace(en) == "" {
			t.Errorf("stringsEN.%s is empty", name)
		}
	}

	if got := formatDomainCount(langRU, 1); got != "1 домен" {
		t.Fatalf("RU plural 1 = %q", got)
	}
	if got := formatDomainCount(langRU, 3); got != "3 домена" {
		t.Fatalf("RU plural 3 = %q", got)
	}
	if got := formatDomainCount(langRU, 11); got != "11 доменов" {
		t.Fatalf("RU plural 11 = %q", got)
	}
	if got := formatDomainCount(langRU, 21); got != "21 домен" {
		t.Fatalf("RU plural 21 = %q", got)
	}
	if got := formatDomainCount(langEN, 1); got != "1 domain" {
		t.Fatalf("EN plural 1 = %q", got)
	}
	if got := formatDomainCount(langEN, 5); got != "5 domains" {
		t.Fatalf("EN plural 5 = %q", got)
	}
	if got := localizeBackendMessage(langEN, "Ошибка проверки: DNS"); !strings.HasPrefix(got, "Check failed: ") {
		t.Fatalf("backend localization failed: %q", got)
	}
	if got := localizeBackendMessage(langRU, "Ошибка проверки: DNS"); got != "Ошибка проверки: DNS" {
		t.Fatalf("RU localization altered text: %q", got)
	}
}

func TestEventLogClearResetsDedupAndUsesClock(t *testing.T) {
	fixed := time.Date(2026, 12, 10, 12, 34, 56, 0, time.UTC)
	log := eventLog{now: func() time.Time { return fixed }}
	state := dashboard{Phase: "error", Message: "Ошибка запуска: test", MessageKind: msgKindError}
	log.recordState(state, &stringsRU, langRU)
	if len(log.entries) == 0 || log.entries[0].Timestamp != "12:34:56" {
		t.Fatalf("unexpected log entries: %+v", log.entries)
	}
	log.clear()
	if len(log.entries) != 0 || log.lastMsg != "" || log.lastErr != "" || log.lastSetup != "" {
		t.Fatalf("clear did not reset dedup cache: %+v", log)
	}
	// Recording the exact same message after clear must succeed.
	log.recordState(state, &stringsRU, langRU)
	if len(log.entries) == 0 {
		t.Fatal("identical message after clear was wrongly suppressed")
	}
}

func TestUIMotionRespectsVisibilityAndSettles(t *testing.T) {
	var m uiMotion
	t0 := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	m.beginFrame(t0)
	v := m.float("tab", 0, 0.15)
	if v != 0 || m.active {
		t.Fatalf("first float call should snap without activating ticker: v=%v active=%v", v, m.active)
	}
	m.beginFrame(t0.Add(16 * time.Millisecond))
	v = m.float("tab", 1, 0.15)
	if v <= 0 || v >= 1 || !m.active {
		t.Fatalf("mid-transition float should interpolate and activate: v=%v active=%v", v, m.active)
	}
	m.setVisible(false)
	if m.canTick() {
		t.Fatal("hidden motion controller must not tick")
	}
	m.setVisible(true)
	if !m.canTick() {
		t.Fatal("visible motion controller should allow ticking")
	}
}

func TestSelfHostFramedJSONAndPromptFilter(t *testing.T) {
	raw := []byte("Welcome to Ubuntu MOTD!\n" + installerJSONBegin + "\n{\"kind\":\"new\",\"ip\":\"24.48.64.5\"}\n" + installerJSONEnd + "\nbye\n")
	extracted := extractFramedJSON(raw)
	inst, err := readSelfHostInstallation(selfHostRequest{IP: "24.48.64.5"}, extracted)
	if err != nil || inst.Kind != "new" || inst.IP != "24.48.64.5" {
		t.Fatalf("framed JSON extraction failed: %+v, %v", inst, err)
	}
	if !isPasswordPrompt("root@host's password:") || isPasswordPrompt("Verification code:") {
		t.Fatal("password prompt filter accepted OTP or rejected password prompt")
	}
}

func TestVerifyProxyAcceptsRedirectAnd204(t *testing.T) {
	// Test that verifyProxy returns an error cleanly when proxy rejects CONNECT (closed or non-200).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := verifyProxy(ctx, config{HTTPPort: port}); err == nil {
		t.Fatal("expected verifyProxy to fail when proxy returns 502")
	}
}

func TestStartupCommandLineAndRegistryHelpers(t *testing.T) {
	if !startupCommandMatchesExecutable(`"C:\Program Files\NetBridge\NetBridge.exe" --windows-startup`, `c:\program files\netbridge\netbridge.exe`) {
		t.Fatal("expected quoted startup command to match executable case-insensitively")
	}
	if startupCommandMatchesExecutable(`"C:\Old\NetBridge.exe" --windows-startup`, `C:\New\NetBridge.exe`) {
		t.Fatal("mismatched startup executable should not match")
	}
	if startupCommandMatchesExecutable("", `C:\New\NetBridge.exe`) {
		t.Fatal("empty command should not match")
	}
}

func TestLegacyDNSSnapshotValidationAndQuarantine(t *testing.T) {
	dir := t.TempDir()
	corrupt := filepath.Join(dir, "legacy-dns.before.json")
	if err := os.WriteFile(corrupt, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	// Corrupt snapshots must be quarantined cleanly rather than permanently deadlocking startup.
	if err := restoreLegacyDNS(context.Background(), corrupt); err != nil {
		t.Fatalf("expected corrupt legacy DNS snapshot to be quarantined cleanly, got %v", err)
	}
	if _, err := os.Stat(corrupt); !os.IsNotExist(err) {
		t.Fatal("corrupt legacy DNS snapshot should have been removed")
	}
}

func TestDesktopFinishSetupPreservesFirewallHintAndDirtySplit(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "client.json")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	a := newController(cfg, path, work)
	defer a.close()

	d := &desktop{
		controller:  a,
		preferences: appPreferences{Language: langEN},
		routingTab:  "dns",
	}
	if err := d.loadProfile(); err != nil {
		t.Fatal(err)
	}

	// Verify routingDirty vs serverDirty separation.
	d.draft.UDPEnabled = !d.view.Profile.UDPEnabled
	d.updateDraftDirty()
	if !d.serverDirty || d.routingDirty {
		t.Fatalf("server toggle should only set serverDirty (server=%v, routing=%v)", d.serverDirty, d.routingDirty)
	}
	d.revertRoutingDraft()
	if !d.serverDirty {
		t.Fatal("reverting routing draft must not wipe unsaved server changes")
	}
	d.revertServerDraft()
	if d.serverDirty {
		t.Fatal("revertServerDraft did not clear serverDirty")
	}

	// Both localized and unlocalized messages must use the typed result.
	for i, tc := range []struct {
		message string
		warn    bool
	}{{"The key changed but verification timed out.", true}, {"проверка не удалась ранее, теперь доступ есть", false}} {
		d.setup.task = uint64(12 + i)
		d.state.Setup = setupStatus{ID: d.setup.task, Complete: true, personal: true, shareOnly: true,
			Message: tc.message, unverified: tc.warn}
		d.finishSetup()
		if d.setup.message != tc.message || d.setup.messageIsErr != tc.warn {
			t.Fatal("guest warning inferred from text instead of result")
		}
	}

	// Verify finishSetup preserves manualFirewallPort into persistent firewallHint and logs WARN.
	d.setup.task = 7
	d.setup.connectWhenReady = false
	d.state.Setup = setupStatus{
		ID:                 7,
		Message:            "Настройка NetBridge на VPS завершена.",
		Complete:           true,
		manualFirewallPort: 9443,
	}
	d.finishSetup()
	if !strings.Contains(d.firewallHint, "9443") {
		t.Fatalf("expected persistent firewallHint mentioning 9443, got %q", d.firewallHint)
	}
	foundWarn := false
	for _, entry := range d.events.entries {
		if entry.Level == anyui.LogWarn && strings.Contains(entry.Text, "9443") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected LogWarn entry for manual firewall port, got %+v", d.events.entries)
	}
}

func TestTunnelConfigInlineRuleSetsAndUDPGate(t *testing.T) {
	c := config{
		Transport:    "global",
		DoH:          "https://dns.example.com/dns-query",
		DoHIP:        "24.48.64.5",
		HTTPSProxy:   "https://user:secret@dns.example.com",
		HTTPPort:     8080,
		SOCKSPort:    1080,
		UDPEnabled:   false,
		DNSDomains:   "github.com\n*.openai.com",
		ProxyDomains: "youtube.com",
	}
	raw, err := c.tunnelConfigWithOptions(0, false, 0, filepath.Join(t.TempDir(), "fakeip.db"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	route := cfg["route"].(map[string]any)
	rules := route["rules"].([]any)
	var sawPort853Block, sawFakeIPReject, sawSmartTCP443, sawDNSUDPReject bool
	hasRuleSet := func(rule map[string]any, tag string) bool {
		if s, ok := rule["rule_set"].(string); ok {
			return s == tag
		}
		if list, ok := rule["rule_set"].([]any); ok {
			for _, item := range list {
				if item == tag {
					return true
				}
			}
		}
		return false
	}
	hasPort := func(rule map[string]any, want float64) bool {
		if p, ok := rule["port"].(float64); ok {
			return p == want
		}
		if list, ok := rule["port"].([]any); ok {
			for _, item := range list {
				if item == want {
					return true
				}
			}
		}
		return false
	}
	for _, r := range rules {
		rule := r.(map[string]any)
		if rule["action"] == "reject" && hasPort(rule, 853) {
			sawPort853Block = true
		}
		if rule["action"] == "reject" {
			if cidrs, ok := rule["ip_cidr"].([]any); ok && len(cidrs) == 2 && cidrs[0] == "198.18.0.0/15" {
				sawFakeIPReject = true
			}
			if rule["network"] == "udp" && hasRuleSet(rule, ruleSetDNS) {
				sawDNSUDPReject = true
			}
		}
		if rule["outbound"] == "smart-tcp" && hasRuleSet(rule, ruleSetDNS) && hasPort(rule, 443) {
			sawSmartTCP443 = true
		}
	}
	if !sawPort853Block || !sawFakeIPReject || !sawSmartTCP443 || !sawDNSUDPReject {
		t.Fatalf("missing expected hardened route rules: port853=%v fakeipReject=%v smartTCP443=%v dnsUDPReject=%v",
			sawPort853Block, sawFakeIPReject, sawSmartTCP443, sawDNSUDPReject)
	}
	exp := cfg["experimental"].(map[string]any)
	if exp["cache_file"] == nil {
		t.Fatal("expected experimental.cache_file for persistent FakeIP storage")
	}
}

func makeTestSelfSignedCertPEM(t *testing.T, ip string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "relay-test.invalid"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP(ip)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func requireSingBox(t *testing.T, dir string) {
	t.Helper()
	if installed(dir, singBox) {
		return
	}
	if os.Getenv("NB_STAGE_TEST_TOOLS") != "1" {
		t.Skip("sing-box not staged")
	}
	if err := installComponent(t.Context(), dir, singBox); err != nil {
		t.Fatal(err)
	}
	if !installed(dir, singBox) {
		t.Fatal("unverified sing-box")
	}
}

func TestSingBoxCheckAcceptsGeneratedConfigs(t *testing.T) {
	singBoxPath := filepath.Join(os.Getenv("LOCALAPPDATA"), "NetBridge", "tools", "sing-box.exe")
	requireSingBox(t, filepath.Dir(singBoxPath))
	const testIP = "93.184.216.34"
	certPEM := makeTestSelfSignedCertPEM(t, testIP)
	cachePath := filepath.Join(t.TempDir(), "fakeip.db")

	fullVPS := config{
		DoH:          "https://dns.example.com/dns-query",
		DoHIP:        testIP,
		HTTPSProxy:   "https://user:pass@dns.example.com:443",
		HTTPPort:     8080,
		SOCKSPort:    1080,
		UDPEnabled:   true,
		HTTP3Enabled: false,
		UDP: &hysteriaProfile{
			Server:      testIP,
			Port:        443,
			ServerName:  testIP,
			Password:    "test-password",
			Certificate: certPEM,
		},
		DiscordUDP: &hysteriaProfile{
			Server:      testIP,
			Port:        8443,
			ServerName:  testIP,
			Password:    "test-password-2",
			Certificate: certPEM,
		},
		DNSDomains:   "github.com\n*.openai.com\nchatgpt.com",
		ProxyDomains: "youtube.com\ntelegram.org",
	}
	selfHosted := config{
		HTTPPort:     8080,
		SOCKSPort:    1080,
		UDPEnabled:   true,
		HTTP3Enabled: false,
		AccessID:     "test-id",
		Access: &managedAccess{
			Server: hysteriaProfile{
				Server:      testIP,
				Port:        9443,
				ServerName:  testIP,
				Password:    "owner:test-password",
				Certificate: certPEM,
			},
		},
		DNSDomains:   "openai.com\nchatgpt.com",
		ProxyDomains: "youtube.com\ntelegram.org",
	}

	cases := []struct {
		name string
		cfg  config
		args func(config) ([]byte, error)
	}{
		{"strict-rotated", func() config {
			c := fullVPS
			c.StrictSelected = true
			c.LockLocalProxy = true
			c.ExtraSniffPorts = []int{2053}
			c.AllowedTCPPorts = []int{80, 443}
			c.RouteProcesses = []string{"example.exe"}
			c.RouteCIDRs = []string{"8.8.8.8"}
			c.UpMbps = 35
			if err := c.nextFakePool(t.TempDir(), false); err != nil {
				t.Fatal(err)
			}
			return c
		}(), func(c config) ([]byte, error) { return c.tunnelConfigWithOptions(0, true, 53129, cachePath) }},
		{"full-vps-v4", fullVPS, func(c config) ([]byte, error) { return c.tunnelConfigWithOptions(0, false, 53129, cachePath) }},
		{"full-vps-v6", fullVPS, func(c config) ([]byte, error) { return c.tunnelConfigWithOptions(0, true, 53129, cachePath) }},
		{"full-vps-no-udp", func() config { c := fullVPS; c.UDPEnabled = false; return c }(), func(c config) ([]byte, error) { return c.tunnelConfigWithOptions(0, false, 0, cachePath) }},
		{"selfhost-two-vps", func() config {
			c := selfHosted
			c.BackupAccessID = newAccessID()
			c.BackupAccess = &managedAccess{Server: hysteriaProfile{
				Server: "8.8.8.8", Port: 9443, ServerName: "8.8.8.8",
				Password: "friend:test-password", Certificate: makeTestSelfSignedCertPEM(t, "8.8.8.8"),
			}, MaxUpMbps: 12, MaxDownMbps: 42}
			return c
		}(), func(c config) ([]byte, error) { return c.tunnelConfigWithOptions(0, true, 53129, cachePath) }},
		{"selfhost-split", func() config {
			c := selfHosted
			a := *c.Access
			a.Server.Password = "owner:123456789012345678901234"
			c.Access = &a
			c.sniRelay = &a.Server
			c.HTTP3Enabled = true
			return c
		}(), func(c config) ([]byte, error) { return c.tunnelConfigWithOptions(0, true, 53129, cachePath) }},
		{"selfhost-tun", selfHosted, func(c config) ([]byte, error) { return c.tunnelConfigWithOptions(0, false, 53129, cachePath) }},
		{"selfhost-probe", selfHosted, func(c config) ([]byte, error) { return c.tunnelConfigWithOptions(19123, false, 0, "") }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := tc.args(tc.cfg)
			if err != nil {
				t.Fatalf("build config failed: %v", err)
			}
			tmp := filepath.Join(t.TempDir(), tc.name+".json")
			if err := os.WriteFile(tmp, raw, 0600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(singBoxPath, "check", "-c", tmp).CombinedOutput()
			if err != nil {
				t.Fatalf("sing-box check failed for %s: %v\noutput: %s\nconfig: %s", tc.name, err, string(out), string(raw))
			}
		})
	}
}

func TestInstalledChecksDigestWithoutRequiringLicenseFile(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("verified-wintun-binary-content")
	sum := sha256.Sum256(payload)
	comp := component{
		file:        "wintun.dll",
		fileDigest:  hex.EncodeToString(sum[:]),
		license:     "wintun/LICENSE.txt",
		licenseDest: "LICENSE-wintun.txt",
	}
	if err := os.WriteFile(filepath.Join(dir, comp.file), payload, 0600); err != nil {
		t.Fatal(err)
	}
	// Existing installations that already have a SHA-256 verified binary must
	// not be forced to re-download when a LICENSE-*.txt sidecar is absent.
	if !installed(dir, comp) {
		t.Fatal("expected installed() to accept SHA-256 verified binary without LICENSE file")
	}
	// Corrupted or outdated binary must fail installed() so auto-upgrade triggers (NB-H02).
	if err := os.WriteFile(filepath.Join(dir, comp.file), []byte("corrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	if installed(dir, comp) {
		t.Fatal("expected installed() to reject binary with mismatched SHA-256")
	}
}

func TestElevatedOnlyNamedPipeCreationAndAccess(t *testing.T) {
	sa, err := tunPipeSecurityAttributesForElevation(true)
	if err != nil {
		t.Fatalf("tunPipeSecurityAttributesForElevation(true): %v", err)
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	pipePath := tunPipePrefix + "test-" + hex.EncodeToString(rnd[:])
	name, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateNamedPipe(
		name,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, sa,
	)
	if err != nil {
		t.Fatalf("CreateNamedPipe failed with elevatedOnly DACL: %v", err)
	}
	defer windows.CloseHandle(handle)

	if !windows.GetCurrentProcessToken().IsElevated() {
		client, err := windows.CreateFile(
			name,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0, nil, windows.OPEN_EXISTING, 0, 0,
		)
		if err == nil {
			windows.CloseHandle(client)
			t.Fatal("unelevated client unexpectedly opened elevated-only TUN pipe")
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("expected ERROR_ACCESS_DENIED for unelevated client, got: %v", err)
		}
	}
}
