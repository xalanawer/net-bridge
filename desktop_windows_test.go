// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kirpicheff/anyui"
)

func TestDesktopDomainEditorPreservesRoutesAndRemovesService(t *testing.T) {
	catalog := serviceCatalog("# Discord\ndiscord.com\n# Общие домены\ndiscord.com\n")
	editor := domainEditor{groups: groupDomains("*.Discord.com.\r\n# Video\nyoutube.com\n# Video\nyoutu.be\n", catalog)}
	want := "# Discord\n*.Discord.com.\n\n# Video\nyoutube.com\nyoutu.be"
	if got := editor.list(); got != want {
		t.Fatalf("grouped domains = %q, want %q", got, want)
	}
	editor.name = " discord "
	if selected := editor.add(); len(editor.groups) != 2 || selected != editor.groups[0].name {
		t.Fatal("adding the same service should open the existing editor")
	}
	editor.groups = editor.groups[1:]
	if got := editor.list(); got != "# Video\nyoutube.com\nyoutu.be" {
		t.Fatalf("domains after removing the service = %q", got)
	}
}

func TestDesktopFirstRunNavigation(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "client.json")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	a := newController(cfg, path, work)
	defer a.close()
	logo, err := png.Decode(bytes.NewReader(desktopLogoPNG))
	if err != nil {
		t.Fatal(err)
	}
	d := &desktop{controller: a, logo: logo}
	if err := d.loadProfile(); err != nil {
		t.Fatal(err)
	}
	d.home()
	regular, bold, mono := anyui.DefaultTestFonts()
	h, err := anyui.NewHeadless(anyui.Config{Width: 410, Height: 720, Theme: desktopTheme(),
		FontRegular: regular, FontBold: bold, FontMono: mono}, d.draw)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	d.app = h.App()
	press := func(id string, want desktopPage) {
		t.Helper()
		h.Step()
		for _, focus := range h.FocusOrder() {
			if focus == id || strings.HasSuffix(focus, ":"+id) {
				h.InjectFocus(focus)
				h.InjectKey(anyui.KeyEnter, anyui.Modifiers{})
				h.Step()
				if d.page != want {
					t.Fatalf("after %s reached %q, want %q", id, d.page, want)
				}
				return
			}
		}
		t.Fatalf("missing control %q in %v", id, h.FocusOrder())
	}
	press("start-setup", pageChoose)
	press("choose-key", pageKey)
	press("import-key", pageKey)
	if d.setup.message == "" {
		t.Fatal("empty access key should show a validation error")
	}
	press("back", pageChoose)
	press("choose-host", pageHost)
	press("ssh-action", pageHost)
	if d.setup.message == "" {
		t.Fatal("empty SSH address should show a validation error")
	}
	press("back", pageChoose)
	press("back", pageWelcome)

	// A configured owner can manage one connection even with TUN active.
	owner := sampleAccess(t)
	invite, err := encodeAccessKey(owner)
	if err != nil {
		t.Fatal(err)
	}
	owner.Server.Password = "owner:" + strings.Repeat("x", 36)
	if err := a.storeAccess(a.config, storedAccess{Connection: owner, Invite: invite}); err != nil {
		t.Fatal(err)
	}
	if err := d.loadProfile(); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(work, "keys", d.view.Profile.AccessID+".dpapi")
	d.home()
	ctx, cancel := context.WithCancel(a.ctx)
	active := &session{Context: ctx, cancel: cancel, done: make(chan struct{}), config: a.config}
	a.mu.Lock()
	a.run, a.state.Phase = active, "ready"
	a.mu.Unlock()
	completeStop := make(chan struct{})
	go func() {
		<-ctx.Done()
		select {
		case <-completeStop:
		case <-a.ctx.Done():
		}
		a.mu.Lock()
		a.run, a.state.Phase = nil, "idle"
		a.mu.Unlock()
		close(active.done)
	}()
	d.refreshStatus()
	h.Step()
	mainControls := strings.Join(h.FocusOrder(), " ")
	if !strings.Contains(mainControls, "connect") || !strings.Contains(mainControls, "nav-routing") ||
		strings.Contains(mainControls, "delete-server") || strings.Contains(mainControls, "choose-key") ||
		strings.Contains(mainControls, "copy-share") {
		t.Fatalf("unexpected controls on the connection screen: %v", h.FocusOrder())
	}
	press("nav-routing", pageRouting)
	press("nav-settings", pageSettings)
	if !strings.Contains(strings.Join(h.FocusOrder(), " "), "update-application") {
		t.Fatal("update check is not keyboard accessible")
	}
	d.update.candidate = &verifiedUpdate{version: "1.2.3"}
	d.beginUpdate()
	if d.update.busy || d.update.candidate == nil {
		t.Fatal("update attempted to interrupt the active connection")
	}
	d.update = appUpdateState{}
	press("settings-server", pageServer)
	press("share", pageShare)
	if d.shareKey != "" {
		t.Fatal("the access key was generated before confirmation")
	}
	press("generate-share", pageShare)
	generated, err := decodeAccessKey(d.shareKey)
	if err != nil || !strings.HasPrefix(generated.Server.Password, "friend:") || generated.Server.Server != owner.Server.Server {
		t.Fatal("the current server's guest key could not be generated")
	}
	press("back", pageServer)
	if d.shareKey != "" || active.Err() != nil {
		t.Fatal("leaving the share screen retained the key or stopped the session")
	}
	press("delete-server", pageDelete)
	press("confirm-delete", pageDelete)
	close(completeStop)
	awaitSetupResult(t, a, d.setup.task)
	d.refreshStatus()
	if d.page != pageWelcome || !d.view.NeedsSetup || d.state.CanStop || active.Err() == nil {
		t.Fatal("deleting an active connection did not return to first run")
	}
	if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old Windows credentials were not removed")
	}
	press("start-setup", pageChoose)
	press("choose-host", pageHost)
	d.setup.task = 99
	d.state.Setup = setupStatus{ID: 99, Installation: &selfHostInstallation{Kind: "managed", IP: "1.1.1.1", Port: 9443}}
	d.finishSetup()
	if d.page != pageHostChoice {
		t.Fatal("discovery did not open the existing server choices")
	}
	h.Step()
	if !strings.Contains(strings.Join(h.FocusOrder(), " "), "attach-server") ||
		strings.Contains(strings.Join(h.FocusOrder(), " "), "reinstall-server") {
		t.Fatal("using the current server must be offered and reinstall must require confirmation")
	}
}

func TestDesktopRedesignKeyboardModalsI18NAndDPI(t *testing.T) {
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
		routingTab:  "dns",
		preferences: appPreferences{KeepInTray: true, Language: langRU},
	}
	if err := d.loadProfile(); err != nil {
		t.Fatal(err)
	}
	d.view.NeedsSetup = false
	d.view.PresetHost = "198.51.100.42"
	d.view.RelayPort = 443
	d.view.CanShare = true
	d.draft.AccessID = "demo"
	d.view.Profile.AccessID = "demo"
	d.page = pageDashboard

	regular, bold, mono := anyui.DefaultTestFonts()
	strs := anyuiStringsFor(langRU)
	h, err := anyui.NewHeadless(anyui.Config{
		Width:       defaultWindowWidth,
		Height:      defaultWindowHeight,
		Theme:       desktopTheme(),
		Strings:     &strs,
		Frameless:   true,
		FontRegular: regular,
		FontBold:    bold,
		FontMono:    mono,
	}, d.draw)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	d.app = h.App()
	d.clock = h.Time

	settle := func() {
		for i := 0; i < 6; i++ {
			h.AdvanceTime(50 * time.Millisecond)
			h.Step()
		}
	}
	pressID := func(id string) {
		t.Helper()
		h.Step()
		for _, focus := range h.FocusOrder() {
			if focus == id || strings.HasSuffix(focus, ":"+id) {
				h.InjectFocus(focus)
				h.InjectKey(anyui.KeyEnter, anyui.Modifiers{})
				settle()
				return
			}
		}
		t.Fatalf("missing focusable control %q in %v", id, h.FocusOrder())
	}

	settle()
	// Keyboard shortcuts Ctrl+2 -> Routing, Ctrl+3 -> Logs, Ctrl+4 -> Settings, Ctrl+1 -> Dashboard
	h.InjectKey(anyui.Key('2'), anyui.Modifiers{Ctrl: true})
	settle()
	if d.page != pageRouting {
		t.Fatalf("Ctrl+2 reached %q, want %q", d.page, pageRouting)
	}

	// Switch Routing tab to Proxy and test empty search reset
	pressID("tab-proxy")
	if d.routingTab != "proxy" {
		t.Fatalf("tab-proxy did not activate proxy tab, got %q", d.routingTab)
	}
	d.routingQuery = "zzzz-nonexistent-domain"
	settle()
	pressID("clear-route-search")
	if d.routingQuery != "" {
		t.Fatalf("clear-route-search did not clear query, got %q", d.routingQuery)
	}

	// Confirmation modal for removing a service group
	initialGroups := len(d.proxy.groups)
	if initialGroups == 0 {
		t.Fatal("expected preset proxy groups")
	}
	d.pendingRemoveList = "proxy"
	d.pendingRemoveIdx = 0
	d.pendingRemoveName = d.proxy.groups[0].name
	d.pendingRemoveCount = countDomainLines(d.proxy.groups[0].text)
	d.confirmRemoveGroupOpen = true
	settle()
	pressID("modal-rm-cancel")
	if d.confirmRemoveGroupOpen || len(d.proxy.groups) != initialGroups {
		t.Fatal("cancelling remove-group modal should keep all groups")
	}
	d.confirmRemoveGroupOpen = true
	settle()
	pressID("modal-rm-confirm")
	if d.confirmRemoveGroupOpen || len(d.proxy.groups) != initialGroups-1 || !d.hasUnsavedConfig() {
		t.Fatal("confirming remove-group modal should remove group and mark draft dirty")
	}
	pressID("revert-routes")
	if len(d.proxy.groups) != initialGroups || d.hasUnsavedConfig() {
		t.Fatal("revert-routes should restore saved groups and clear dirty flag")
	}

	// Tests tab via Ctrl+3
	h.InjectKey(anyui.Key('3'), anyui.Modifiers{Ctrl: true})
	settle()
	if d.page != pageTests {
		t.Fatalf("Ctrl+3 reached %q, want %q", d.page, pageTests)
	}

	// Settings page via Ctrl+4 + quit confirmation when active
	h.InjectKey(anyui.Key('4'), anyui.Modifiers{Ctrl: true})
	settle()
	if d.page != pageSettings {
		t.Fatalf("Ctrl+4 reached %q, want %q", d.page, pageSettings)
	}
	d.state.CanStop = true
	d.requestQuit()
	if !d.confirmQuitOpen {
		t.Fatal("quitting while connected must open confirmation modal")
	}
	h.InjectKey(anyui.KeyEscape, anyui.Modifiers{})
	settle()
	if d.confirmQuitOpen {
		t.Fatal("Escape must close confirmation modal")
	}

	// Logs page via Ctrl+5 + clear confirmation modal
	d.events.add(anyui.LogInfo, "test event")
	h.InjectKey(anyui.Key('5'), anyui.Modifiers{Ctrl: true})
	settle()
	if d.page != pageLogs {
		t.Fatalf("Ctrl+5 reached %q, want %q", d.page, pageLogs)
	}
	pressID("logs-clear")
	if !d.confirmClearLogsOpen {
		t.Fatal("logs-clear must open confirmation modal")
	}
	pressID("modal-logs-confirm")
	if len(d.events.entries) != 0 {
		t.Fatal("confirming clear logs should clear entries")
	}

	// Transient toast notification auto-dismisses after duration
	d.showToast("Системный DNS и HTTPS через TUN работают", calloutSuccess, 2*time.Second)
	settle()
	if len(d.toasts) != 1 {
		t.Fatalf("expected 1 active toast, got %d", len(d.toasts))
	}
	h.AdvanceTime(2500 * time.Millisecond)
	h.Step()
	if len(d.toasts) != 0 {
		t.Fatalf("toast did not auto-dismiss after expiry, still have %d", len(d.toasts))
	}

	// Language switch RU -> EN -> RU
	d.preferences.Language = langEN
	h.UI().SetStrings(anyuiStringsFor(langEN))
	if d.tr().NavHome != "Overview" {
		t.Fatalf("EN translation mismatch: %q", d.tr().NavHome)
	}
	settle()
	d.preferences.Language = langRU
	h.UI().SetStrings(anyuiStringsFor(langRU))

	// DPI scaling resilience (100%, 125%, 150%, 175%, 200%)
	h.InjectKey(anyui.Key('1'), anyui.Modifiers{Ctrl: true})
	for _, sc := range []float32{1.0, 1.25, 1.5, 1.75, 2.0} {
		h.SetScale(sc)
		settle()
		img := h.CaptureImage()
		if img.Bounds().Empty() {
			t.Fatalf("empty image rendered at scale %.2f", sc)
		}
	}
}

func TestDesktopVisualCaptureAndBenchmark(t *testing.T) {
	outDir := os.Getenv("NB_CAPTURE_DIR")
	if outDir == "" {
		t.Skip("set NB_CAPTURE_DIR to export visual verification screenshots and benchmark")
	}
	makeEnv := func(w, h int, scale float32, lang string) (*desktop, *anyui.Headless, func()) {
		work := t.TempDir()
		path := filepath.Join(work, "client.json")
		cfg, err := loadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		a := newController(cfg, path, work)
		logo, err := decodeDesktopLogo()
		if err != nil {
			t.Fatal(err)
		}
		d := &desktop{
			controller: a,
			logo:       logo,
			frameless:  true,
			routingTab: "dns",
			preferences: appPreferences{
				KeepInTray: true,
				Language:   lang,
			},
		}
		if err := d.loadProfile(); err != nil {
			t.Fatal(err)
		}
		d.home()
		d.events.add(anyui.LogInfo, d.tr().LogEventStarted)
		d.events.add(anyui.LogInfo, "Запускаем локальные службы…")
		d.events.add(anyui.LogInfo, d.tr().LogEventConnected)
		d.events.add(anyui.LogWarn, "Предупреждение DNS: проверка кэша")
		d.events.add(anyui.LogError, "Таймаут тестового запроса к узлу")

		regular, bold, mono := anyui.DefaultTestFonts()
		strs := anyuiStringsFor(lang)
		hl, err := anyui.NewHeadless(anyui.Config{
			Width:       int(float32(w) * scale),
			Height:      int(float32(h) * scale),
			Theme:       desktopTheme(),
			Strings:     &strs,
			Frameless:   true,
			FontRegular: regular,
			FontBold:    bold,
			FontMono:    mono,
		}, d.draw)
		if err != nil {
			t.Fatal(err)
		}
		if scale != 1.0 {
			hl.SetScale(scale)
		}
		d.app = hl.App()
		d.clock = hl.Time
		return d, hl, func() {
			hl.Close()
			a.close()
		}
	}

	snap := func(hl *anyui.Headless, name string) {
		for i := 0; i < 10; i++ {
			hl.AdvanceTime(50 * time.Millisecond)
			hl.Step()
		}
		if err := hl.CapturePNG(filepath.Join(outDir, name+".png")); err != nil {
			t.Fatal(err)
		}
	}

	// Wide RU (820x580 @ 100%)
	d, hl, cleanup := makeEnv(defaultWindowWidth, defaultWindowHeight, 1.0, langRU)
	snap(hl, "wide_ru_01_welcome")
	d.update.candidate = &verifiedUpdate{version: "1.2.3"}
	snap(hl, "wide_ru_01_available_update")
	d.update = appUpdateState{}
	d.openSetup(pageChoose)
	snap(hl, "wide_ru_02_choose")
	d.openSetup(pageKey)
	d.setup.message = "Некорректный ключ NetBridge."
	d.setup.messageIsErr = true
	snap(hl, "wide_ru_03_key_err")
	d.openSetup(pageHost)
	d.setup.ip = "198.51.100.42"
	d.setup.fingerprint = "SHA256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b"
	snap(hl, "wide_ru_04_host_fp")

	d.view.NeedsSetup = false
	d.view.PresetHost = "198.51.100.42"
	d.view.RelayPort = 443
	d.view.CanShare = true
	d.view.ActiveProfileName = "Германия VPS"
	d.view.ActiveLastConnected = hl.Time().Add(-14*time.Minute - 32*time.Second).UTC().Format(time.RFC3339)
	d.view.ActiveBytesRx = 149003264
	d.view.ActiveBytesTx = 44145049
	d.view.CertNotAfter = "2031-12-07"
	d.view.Profiles = []profileListItem{
		{
			ID:              "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Name:            "Германия VPS",
			Server:          "198.51.100.42",
			Port:            443,
			LastConnectedAt: d.view.ActiveLastConnected,
			BytesRx:         d.view.ActiveBytesRx,
			BytesTx:         d.view.ActiveBytesTx,
			Active:          true,
			IsOwner:         true,
		},
		{
			ID:              "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			Name:            "Нидерланды Резерв",
			Server:          "203.0.113.77",
			Port:            9443,
			LastConnectedAt: hl.Time().Add(-26 * time.Hour).UTC().Format(time.RFC3339),
			BytesRx:         48120300,
			BytesTx:         6820100,
			Active:          false,
		},
	}
	d.draft.AccessID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	d.view.Profile.AccessID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	d.draft.UDPEnabled = true
	d.view.Profile.UDPEnabled = true
	d.routingDirty, d.serverDirty = false, false
	d.page = pageDashboard
	d.state = dashboard{Phase: "idle", TUN: true}
	snap(hl, "wide_ru_05_dash_idle")

	d.connectedAt = hl.Time().Add(-14*time.Minute - 32*time.Second)
	d.state = dashboard{
		Phase: "ready", CanStop: true, TUN: true,
		HTTPProxy: "127.0.0.1:8080", SOCKSProxy: "127.0.0.1:1080",
		ConnectedAt: d.connectedAt.UTC().Format(time.RFC3339),
		TotalRx:     d.view.ActiveBytesRx,
		TotalTx:     d.view.ActiveBytesTx,
		RateRx:      1310720,
		RateTx:      49152,
		Message:     "Системный DNS и HTTPS через TUN работают",
	}
	snap(hl, "wide_ru_06_dash_ready")

	d.showToast("Системный DNS и HTTPS через TUN работают", calloutSuccess, 4*time.Second)
	snap(hl, "wide_ru_06b_dash_toast")
	d.toasts = nil

	d.state = dashboard{Phase: "error", Message: "Порт DNS/UDP 5354 занят другим процессом Windows", TUN: true}
	snap(hl, "wide_ru_07_dash_error")

	d.state = dashboard{
		Phase: "ready", CanStop: true, TUN: true,
		HTTPProxy: "127.0.0.1:8080", SOCKSProxy: "127.0.0.1:1080",
		Message: "Локальные службы запущены",
	}
	d.page = pageRouting
	if len(d.dns.groups) > 0 {
		d.routingSelectedName = d.dns.groups[0].name
	}
	snap(hl, "wide_ru_08_routing")
	if len(d.dns.groups) > 0 {
		origText := d.dns.groups[0].text
		d.dns.groups[0].text = "bad domain!"
		d.dns.groups[0].invalidateCache()
		snap(hl, "wide_ru_08a_routing_err")
		d.dns.groups[0].text = origText
		d.dns.groups[0].invalidateCache()
	}

	d.page = pageTests
	d.tests.items = defaultServiceTestItems()
	d.tests.hasRun = true
	d.tests.running = true
	d.tests.items[0].Status, d.tests.items[0].Latency = testStatusOK, 64*time.Millisecond
	d.tests.items[1].Status, d.tests.items[1].Latency = testStatusOK, 82*time.Millisecond
	d.tests.items[2].Status, d.tests.items[2].Latency = testStatusOK, 95*time.Millisecond
	d.tests.items[3].Status, d.tests.items[3].Latency = testStatusOK, 118*time.Millisecond
	d.tests.items[4].Status, d.tests.items[4].ErrCode = testStatusFail, testErrTimeout
	d.tests.items[5].Status, d.tests.items[5].Latency = testStatusOK, 47*time.Millisecond
	d.tests.items[6].Status = testStatusRunning
	d.tests.items[7].Status = testStatusPending
	d.tests.items[8].Status = testStatusPending
	d.tests.items[9].Status = testStatusPending
	d.tests.items[10].Status = testStatusPending
	snap(hl, "wide_ru_08b_tests")
	d.tests.running = false

	d.page = pageLogs
	snap(hl, "wide_ru_09_logs")

	d.page = pageSettings
	snap(hl, "wide_ru_10_settings_top")
	hl.InjectMouseMove(500, 300)
	hl.InjectMouseWheel(0, -10)
	snap(hl, "wide_ru_11_settings_bottom")

	d.serverReturn = pageSettings
	d.page = pageServer
	snap(hl, "wide_ru_12_server")
	hl.InjectMouseMove(500, 300)
	hl.InjectMouseWheel(0, -14)
	snap(hl, "wide_ru_12b_server_bottom")

	// Benchmark 100 frames on wide dashboard_ready
	d.page = pageDashboard
	for i := 0; i < 10; i++ {
		hl.AdvanceTime(50 * time.Millisecond)
		hl.Step()
	}
	runtime.GC()
	var m1, m2 runtime.MemStats
	runtime.ReadMemStats(&m1)
	start := time.Now()
	const frames = 100
	for i := 0; i < frames; i++ {
		hl.Step()
	}
	elapsed := time.Since(start)
	runtime.ReadMemStats(&m2)
	fmt.Printf("AFTER_WIDE_BENCH frames=%d total=%v avg=%v allocs=%d bytes=%d heapInuse=%d\n",
		frames, elapsed, elapsed/frames, m2.Mallocs-m1.Mallocs, m2.TotalAlloc-m1.TotalAlloc, m2.HeapInuse)
	cleanup()

	// Wide EN (820x580 @ 100%)
	dEN, hlEN, cleanEN := makeEnv(defaultWindowWidth, defaultWindowHeight, 1.0, langEN)
	dEN.view.NeedsSetup = false
	dEN.view.PresetHost = "198.51.100.42"
	dEN.view.RelayPort = 443
	dEN.view.CanShare = true
	dEN.draft.AccessID = "demo"
	dEN.view.Profile.AccessID = "demo"
	dEN.draft.UDPEnabled = true
	dEN.view.Profile.UDPEnabled = true
	dEN.connectedAt = hlEN.Time().Add(-5 * time.Minute)
	dEN.state = dashboard{
		Phase: "ready", CanStop: true, TUN: true,
		HTTPProxy: "127.0.0.1:8080", SOCKSProxy: "127.0.0.1:1080",
	}
	dEN.page = pageDashboard
	snap(hlEN, "wide_en_01_dash_ready")
	dEN.page = pageSettings
	snap(hlEN, "wide_en_02_settings")
	cleanEN()

	// Compact RU (410x720 @ 100%) + exact apples-to-apples benchmark vs baseline
	dC, hlC, cleanC := makeEnv(410, 720, 1.0, langRU)
	dC.view.NeedsSetup = false
	dC.view.PresetHost = "198.51.100.42"
	dC.view.RelayPort = 443
	dC.view.CanShare = true
	dC.draft.AccessID = "demo"
	dC.view.Profile.AccessID = "demo"
	dC.draft.UDPEnabled = true
	dC.view.Profile.UDPEnabled = true
	dC.state = dashboard{
		Phase: "ready", CanStop: true, TUN: true,
		HTTPProxy: "127.0.0.1:8080", SOCKSProxy: "127.0.0.1:1080",
	}
	dC.page = pageDashboard
	snap(hlC, "compact_ru_01_dash_ready")
	dC.page = pageRouting
	snap(hlC, "compact_ru_02_routing")
	dC.page = pageTests
	dC.tests.items = defaultServiceTestItems()
	dC.tests.hasRun = true
	for i := range dC.tests.items {
		dC.tests.items[i].Status = testStatusOK
		dC.tests.items[i].Latency = time.Duration(45+i*11) * time.Millisecond
	}
	snap(hlC, "compact_ru_02b_tests")
	dC.page = pageSettings
	snap(hlC, "compact_ru_03_settings")

	dC.page = pageDashboard
	for i := 0; i < 10; i++ {
		hlC.AdvanceTime(50 * time.Millisecond)
		hlC.Step()
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	start = time.Now()
	for i := 0; i < frames; i++ {
		hlC.Step()
	}
	elapsed = time.Since(start)
	runtime.ReadMemStats(&m2)
	fmt.Printf("AFTER_COMPACT_BENCH frames=%d total=%v avg=%v allocs=%d bytes=%d heapInuse=%d\n",
		frames, elapsed, elapsed/frames, m2.Mallocs-m1.Mallocs, m2.TotalAlloc-m1.TotalAlloc, m2.HeapInuse)
	cleanC()

	// HiDPI 150% (820x580 dp -> 1230x870 px)
	dHi, hlHi, cleanHi := makeEnv(defaultWindowWidth, defaultWindowHeight, 1.5, langRU)
	dHi.view.NeedsSetup = false
	dHi.view.PresetHost = "198.51.100.42"
	dHi.view.RelayPort = 443
	dHi.view.CanShare = true
	dHi.draft.AccessID = "demo"
	dHi.view.Profile.AccessID = "demo"
	dHi.state = dashboard{
		Phase: "ready", CanStop: true, TUN: true,
		HTTPProxy: "127.0.0.1:8080", SOCKSProxy: "127.0.0.1:1080",
	}
	dHi.page = pageDashboard
	snap(hlHi, "hidpi150_ru_dash_ready")
	cleanHi()
}

func TestServiceTestRunnerSequentialAndOrder(t *testing.T) {
	wantOrder := []string{
		"Gemini", "ChatGPT", "Claude", "Grok", "Patreon",
		"YouTube", "Spotify", "TikTok", "Copilot", "HuggingFace", "Discord",
	}
	var r serviceTestRunner
	var order []string
	active := 0
	maxConcurrent := 0
	done := make(chan [2]int, 1)

	r.probe = func(ctx context.Context, item serviceTestItem) (time.Duration, int, serviceTestErrCode) {
		active++
		if active > maxConcurrent {
			maxConcurrent = active
		}
		order = append(order, item.Name)
		time.Sleep(2 * time.Millisecond)
		active--
		if item.Name == "Patreon" {
			return 50 * time.Millisecond, 0, testErrTimeout
		}
		return 35 * time.Millisecond, 200, testErrNone
	}

	r.start(context.Background(), nil, func(okCount, total int) {
		done <- [2]int{okCount, total}
	})

	select {
	case res := <-done:
		if res[0] != 10 || res[1] != 11 {
			t.Fatalf("got ok=%d total=%d, want 10/11", res[0], res[1])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("service test runner timed out")
	}

	if maxConcurrent != 1 {
		t.Fatalf("expected strictly sequential execution (maxConcurrent=1), got %d", maxConcurrent)
	}
	if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("unexpected service test order:\ngot:  %v\nwant: %v", order, wantOrder)
	}
	snap := r.snapshot()
	if snap.Running || !snap.HasRun || snap.OKCount != 10 || snap.FailCount != 1 {
		t.Fatalf("unexpected final snapshot: %+v", snap)
	}

	// Verify check-success message does not stick as permanent Dashboard callout.
	d := &desktop{state: dashboard{Phase: "ready", Message: "Системный DNS и HTTPS через TUN работают", MessageKind: msgKindSuccess}}
	if d.hasConnectionCallout() {
		t.Fatal("check success message must not render as permanent Dashboard callout")
	}
}

func TestMultiKeyProfilesTrafficAndCleanDeletion(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "client.json")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	a := newController(cfg, path, work)
	defer a.close()

	acc1 := sampleAccess(t)
	acc2 := sampleAccess(t)
	acc2.Server.Port = 9443

	// Store two named keys and verify both coexist without overwriting each other.
	if err := a.storeAccessWithName(a.config, storedAccess{Connection: acc1}, "Германия VPS", false); err != nil {
		t.Fatalf("store key 1: %v", err)
	}
	id1 := a.config.AccessID
	if err := a.storeAccessWithName(a.config, storedAccess{Connection: acc2}, "Нидерланды Резерв", true); err != nil {
		t.Fatalf("store key 2 while keeping active: %v", err)
	}
	if a.config.AccessID != id1 {
		t.Fatalf("keepActive=true changed active key from %s to %s", id1, a.config.AccessID)
	}
	view, err := a.viewProfile()
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Profiles) != 2 || view.ActiveProfileName != "Германия VPS" {
		t.Fatalf("expected 2 named profiles with active Германия VPS, got %+v", view.Profiles)
	}
	id2 := view.Profiles[1].ID

	// Simulate live traffic polling and persistence on Key #1.
	samples := []trafficSample{
		{RxBytes: 1000, TxBytes: 500},
		{RxBytes: 1000 + 204800, TxBytes: 500 + 51200},
		{RxBytes: 4096, TxBytes: 1024}, // adapter recreate counter reset
	}
	idx := 0
	a.traffic.reader = func() (trafficSample, bool) {
		if idx >= len(samples) {
			return samples[len(samples)-1], true
		}
		s := samples[idx]
		idx++
		return s, true
	}
	t0 := time.Date(2026, 12, 10, 9, 15, 0, 0, time.UTC)
	a.mu.Lock()
	a.run = &session{Context: context.Background()}
	a.state.Phase = "ready"
	a.beginSessionTrafficLocked(t0)
	if !a.pollSessionTrafficLocked(t0.Add(time.Second)) {
		t.Fatal("expected first traffic poll delta to report change")
	}
	if !a.pollSessionTrafficLocked(t0.Add(2 * time.Second)) {
		t.Fatal("expected counter-reset poll delta to report change")
	}
	a.flushTrafficLocked(t0.Add(2 * time.Second))
	a.run = nil
	a.state.Phase = "idle"
	a.mu.Unlock()

	view, err = a.viewProfile()
	if err != nil {
		t.Fatal(err)
	}
	if view.ActiveBytesRx != 204800+4096 || view.ActiveBytesTx != 51200+1024 {
		t.Fatalf("unexpected persisted traffic: rx=%d tx=%d", view.ActiveBytesRx, view.ActiveBytesTx)
	}
	if view.ActiveLastConnected == "" {
		t.Fatal("expected LastConnectedAt to be persisted on profile")
	}

	// Switch to Key #2 and verify Key #1's traffic remains preserved.
	if err := a.switchProfile(id2); err != nil {
		t.Fatalf("switchProfile: %v", err)
	}
	view, err = a.viewProfile()
	if err != nil {
		t.Fatal(err)
	}
	if view.Profile.AccessID != id2 || view.ActiveProfileName != "Нидерланды Резерв" {
		t.Fatalf("switchProfile did not activate key 2: %+v", view)
	}

	// Delete inactive Key #1: file removed, Key #2 remains active.
	taskID, err := a.deleteProfile(id1)
	if err != nil {
		t.Fatalf("deleteProfile inactive: %v", err)
	}
	awaitSetupResult(t, a, taskID)
	if _, statErr := os.Stat(filepath.Join(work, "keys", id1+".dpapi")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("deleted key DPAPI file still exists")
	}
	view, err = a.viewProfile()
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Profiles) != 1 || view.Profile.AccessID != id2 || view.NeedsSetup {
		t.Fatalf("unexpected state after deleting inactive key: %+v", view)
	}

	// Delete last remaining Key #2: transitions cleanly back to NeedsSetup.
	taskID, err = a.deleteProfile(id2)
	if err != nil {
		t.Fatalf("deleteProfile last: %v", err)
	}
	awaitSetupResult(t, a, taskID)
	if _, statErr := os.Stat(filepath.Join(work, "keys", id2+".dpapi")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("last deleted key DPAPI file still exists")
	}
	view, err = a.viewProfile()
	if err != nil {
		t.Fatal(err)
	}
	if !view.NeedsSetup || len(view.Profiles) != 0 {
		t.Fatalf("expected NeedsSetup after deleting last key, got %+v", view)
	}

	// Formatting sanity checks.
	if got := formatBytes(langRU, 1536); got != "1.50 КБ" {
		t.Fatalf("formatBytes RU = %q", got)
	}
	if got := formatRate(langEN, 2*1024*1024); got != "2.00 MB/s" {
		t.Fatalf("formatRate EN = %q", got)
	}
}

func TestRoutingScrollDoesNotClickThroughToToolbar(t *testing.T) {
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
		routingTab:  "dns",
		preferences: appPreferences{Language: langRU},
	}
	if err := d.loadProfile(); err != nil {
		t.Fatal(err)
	}
	d.view.NeedsSetup = false
	d.page = pageRouting
	if len(d.dns.groups) < 5 {
		t.Fatal("expected preset DNS groups")
	}
	d.routingSelectedName = d.dns.groups[len(d.dns.groups)-1].name

	regular, bold, mono := anyui.DefaultTestFonts()
	strs := anyuiStringsFor(langRU)
	hl, err := anyui.NewHeadless(anyui.Config{
		Width:       defaultWindowWidth,
		Height:      defaultWindowHeight,
		Theme:       desktopTheme(),
		Strings:     &strs,
		Frameless:   true,
		FontRegular: regular,
		FontBold:    bold,
		FontMono:    mono,
	}, d.draw)
	if err != nil {
		t.Fatal(err)
	}
	defer hl.Close()
	d.app = hl.App()
	d.clock = hl.Time
	hl.Step()

	// Scroll the left service list down so top items move behind the toolbar.
	hl.InjectMouseMove(280, 260)
	hl.InjectMouseWheel(0, -10)
	hl.Step()

	// Click over the top toolbar area (above the ScrollView) where scrolled-out rows sit invisibly.
	before := d.routingSelectedName
	hl.InjectMouseMove(280, 110)
	hl.InjectMouseDown(280, 110, anyui.MouseLeft)
	hl.Step()
	hl.InjectMouseUp(280, 110, anyui.MouseLeft)
	hl.Step()
	if d.routingSelectedName != before {
		t.Fatalf("toolbar click leaked through to scrolled-out service row: selected changed from %q to %q", before, d.routingSelectedName)
	}

	// Mouse wheel over the right-hand TextArea must scroll the domain lines cleanly.
	d.routingSelectedName = d.dns.groups[0].name
	hl.Step()
	imgBefore := hl.CaptureImage()
	hl.InjectMouseMove(620, 280)
	hl.InjectMouseWheel(0, -5)
	hl.Step()
	imgAfter := hl.CaptureImage()
	diffPixels := 0
	for y := 210; y < 440; y++ {
		for x := 500; x < 780; x++ {
			if imgBefore.At(x, y) != imgAfter.At(x, y) {
				diffPixels++
			}
		}
	}
	if diffPixels < 200 {
		t.Fatalf("expected mouse wheel over domain TextArea to scroll text, got only %d changed pixels", diffPixels)
	}
}

func TestTrayCloseDecisionAllowsExitWhenDisconnected(t *testing.T) {
	canStop := false
	modalOpened := false
	tw := &trayWindow{
		added: true,
		onCloseRequest: func() bool {
			if canStop {
				modalOpened = true
				return true
			}
			return false
		},
	}

	// Case 1: Disconnected, keepInTray=false -> must NOT swallow WM_CLOSE (closes app).
	tw.keepInTray.Store(false)
	if tw.shouldInterceptClose(0) || modalOpened {
		t.Fatal("WM_CLOSE must close the app when disconnected and keepInTray=false")
	}

	// Case 2: Disconnected, keepInTray=true -> hides to tray.
	tw.keepInTray.Store(true)
	if !tw.shouldInterceptClose(0) || modalOpened {
		t.Fatal("WM_CLOSE must hide to tray when keepInTray=true")
	}

	// Case 3: Connected, keepInTray=false -> intercepts and opens confirmation modal.
	canStop = true
	tw.keepInTray.Store(false)
	if !tw.shouldInterceptClose(0) || !modalOpened {
		t.Fatal("WM_CLOSE must open confirmation modal when connected and keepInTray=false")
	}

	// Case 4: Explicit quit (from Tray Quit / Settings Quit / Modal Confirm) -> NEVER swallows WM_CLOSE.
	modalOpened = false
	tw.keepInTray.Store(true)
	tw.quitting.Store(true)
	if tw.shouldInterceptClose(0) || modalOpened {
		t.Fatal("explicit quit must always allow WM_CLOSE to close the app")
	}
}
