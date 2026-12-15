// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	_ "embed"
	"image"
	"image/color"
	"image/png"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kirpicheff/anyui"
)

//go:embed ui/utils/icon2.png
var desktopLogoPNG []byte

type desktopPage string

const (
	pageDashboard  desktopPage = "dashboard"
	pageRouting    desktopPage = "routing"
	pageTests      desktopPage = "tests"
	pageLogs       desktopPage = "logs"
	pageSettings   desktopPage = "settings"
	pageServer     desktopPage = "server"
	pageWelcome    desktopPage = "welcome"
	pageChoose     desktopPage = "choose"
	pageKey        desktopPage = "key"
	pageHost       desktopPage = "host"
	pageHostChoice desktopPage = "host-choice"
	pageDelete     desktopPage = "delete"
	pageShare      desktopPage = "share"
	pageRemove     desktopPage = "remove"
	pageRevoke     desktopPage = "revoke"
	pageRotateCert desktopPage = "rotate-cert"
)

type desktop struct {
	update               appUpdateState
	controller           *controller
	profileOverride      string
	app                  *anyui.App
	ui                   *anyui.UI
	tray                 *trayWindow
	done                 chan struct{}
	logo                 image.Image
	frameless            bool
	shortcutsBound       bool
	preferences          appPreferences
	preferencesErr       string
	page, drawnPage      desktopPage
	serverReturn         desktopPage
	shareReturn          desktopPage
	view                 profileView
	draft                config
	state                dashboard
	message              string
	messageIsErr         bool
	firewallHint         string
	shareKey             string
	dns, proxy           domainEditor
	savedDNSList         string
	savedProxyList       string
	routingDirty         bool
	serverDirty          bool
	routingTab           string
	routingQuery         string
	routingSelectedName  string
	routingCompactDetail bool
	setup                setupForm
	events               eventLog
	tests                serviceTestRunner
	motion               uiMotion
	clock                func() time.Time
	connectedAt          time.Time
	hwnd                 atomic.Uintptr
	dashboardVisible     atomic.Bool
	dialogOpen           atomic.Bool
	lastDisconnectSeq    uint64
	lastNoticeSeq        uint64
	notifyDisconnect     func(title, body string)

	// Compact floating toast notifications
	toasts            []uiToast
	nextToastID       uint64
	toastOverlayCount int
	toastWakeMu       sync.Mutex
	toastWakeTimer    *time.Timer
	toastWakeAt       time.Time
	visibilityWake    chan struct{}
	credScopeGen      uint64

	// Confirmation modals (long-lived state fields per AnyUI Modal contract)
	confirmQuitOpen        bool
	confirmClearLogsOpen   bool
	confirmRemoveGroupOpen bool
	confirmDeleteKeyOpen   bool
	pendingModalFocus      string
	pendingModalArmed      bool
	pendingRemoveList      string
	pendingRemoveIdx       int
	pendingRemoveName      string
	pendingRemoveCount     int
	pendingDeleteKeyID     string
	pendingDeleteKeyName   string
	pendingDeleteKeyActive bool
}

func decodeDesktopLogo() (image.Image, error) {
	src, err := png.Decode(bytes.NewReader(desktopLogoPNG))
	if err != nil {
		return nil, err
	}
	b := src.Bounds()
	dst := image.NewNRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, g, bl, a := src.At(x, y).RGBA()
			// Convert white-on-black monochrome emblem into clean anti-aliased alpha.
			luma := (r*299 + g*587 + bl*114) / 1000
			alpha := uint8((luma * a) / (0xffff * 0x101))
			if alpha < 6 {
				alpha = 0
			}
			dst.SetNRGBA(x-b.Min.X, y-b.Min.Y, color.NRGBA{R: 245, G: 245, B: 245, A: alpha})
		}
	}
	return dst, nil
}

func runDesktop(a *controller, profileOverride string, launchAtLogin bool) error {
	logo, err := decodeDesktopLogo()
	if err != nil {
		return err
	}
	done := make(chan struct{})
	defer close(done)

	d := &desktop{
		controller:      a,
		profileOverride: profileOverride,
		logo:            logo,
		frameless:       true,
		done:            done,
		routingTab:      "dns",
		visibilityWake:  make(chan struct{}, 1),
	}
	d.events.now = d.now
	d.motion.shouldTick = d.windowIsVisible
	if err := d.loadProfile(); err != nil {
		return err
	}
	d.home()
	prefs, err := preferences()
	d.preferences = prefs
	if err != nil {
		d.preferencesErr = err.Error()
	}
	d.preferences.Language = normalizeLanguage(d.preferences.Language)
	d.state = a.status()
	d.lastDisconnectSeq = d.state.DisconnectSeq
	d.lastNoticeSeq = d.state.NoticeSeq
	d.events.add(anyui.LogInfo, d.tr().LogEventStarted)
	d.events.recordState(d.state, d.tr(), d.lang())

	theme := desktopTheme()
	uiStrs := anyuiStringsFor(d.lang())
	titleBg := uiPalette.BgPrimary
	titleFg := uiPalette.TextPrimary
	borderCol := uiPalette.Border

	d.app = anyui.NewApp(anyui.Config{
		Title:          "NetBridge",
		Width:          defaultWindowWidth,
		Height:         defaultWindowHeight,
		MinWidth:       minWindowWidth,
		MinHeight:      minWindowHeight,
		Theme:          theme,
		Strings:        &uiStrs,
		DarkTitle:      true,
		Frameless:      true,
		TitleBarHeight: int(titleBarHeight),
		TitleBarColor:  &titleBg,
		TitleTextColor: &titleFg,
		BorderColor:    &borderCol,
		HitTest: func(xPx, yPx int) anyui.HitTestResult {
			return d.hitTestTitleBar(xPx, yPx)
		},
	})
	defer d.motion.stop()

	var windowErr error
	initialized := false
	err = d.app.Run(func(u *anyui.UI) {
		if !initialized {
			initialized = true
			d.bindWindow(u)
			window := u.Window()
			hideOnStartup := launchAtLogin && prefs.Startup && !d.view.NeedsSetup
			if hideOnStartup && window != nil {
				window.Hide()
				d.motion.setVisible(false)
			}
			d.app.Dispatch(func() {
				handle := window.NativeHandle()
				d.hwnd.Store(handle)
				centerWindow(handle)
				d.tray, windowErr = newTrayWindow(handle, a, prefs.KeepInTray, d.lang(), d.quit)
				if windowErr != nil {
					d.quit()
					return
				}
				d.tray.needsSetup = func() bool {
					return d.view.NeedsSetup
				}
				d.tray.onShow = func() {
					d.motion.setVisible(true)
					d.signalVisibilityWake()
					d.app.Dispatch(d.refreshStatus)
				}
				d.tray.onHide = func() {
					d.motion.setVisible(false)
					d.signalVisibilityWake()
				}
				d.tray.onInstallerClose = func() bool {
					if d.hasUnsavedConfig() {
						d.tray.show()
						d.app.Dispatch(func() { d.protectDraft() })
						return true
					}
					return false
				}
				d.tray.onCloseRequest = func() bool {
					if d.tray.onInstallerClose() {
						return true
					}
					if d.controller.status().CanStop {
						d.tray.show()
						d.app.Dispatch(func() {
							d.openQuitConfirm()
						})
						return true
					}
					return false
				}
				if hideOnStartup {
					if !d.tray.added {
						d.tray.show()
					}
					if err := a.startSaved(); err != nil {
						a.reportStartError(err)
						d.tray.show()
					}
				}
				confirmRunningUpdate()
				go d.watchStatus(done, d.state)
			})
		}
		d.draw(u)
	})
	if err != nil {
		return err
	}
	return windowErr
}

func (d *desktop) hitTestTitleBar(xPx, yPx int) anyui.HitTestResult {
	if d.ui == nil {
		return anyui.HitClient
	}
	return d.ui.TitleBarHitTest(anyui.Px(xPx), anyui.Px(yPx))
}

func (d *desktop) setPage(page desktopPage) {
	if d.page == page {
		return
	}
	prev := d.page
	d.page = page
	if prev != "" {
		d.message = ""
		d.messageIsErr = false
	}
}

func (d *desktop) hasNonToastOverlay(u *anyui.UI) bool {
	if u == nil {
		return false
	}
	return len(u.ActiveOverlayRects()) > d.toastOverlayCount
}

func (d *desktop) bindWindow(u *anyui.UI) {
	if d.shortcutsBound {
		return
	}
	d.shortcutsBound = true

	u.Shortcut(anyui.Key('1'), anyui.Modifiers{Ctrl: true}, func() {
		if d.hasModalOpen() || d.hasNonToastOverlay(u) {
			return
		}
		if !d.view.NeedsSetup && d.isMainShellPage() {
			d.setPage(pageDashboard)
		}
	})
	u.Shortcut(anyui.Key('2'), anyui.Modifiers{Ctrl: true}, func() {
		if d.hasModalOpen() || d.hasNonToastOverlay(u) {
			return
		}
		if !d.view.NeedsSetup && d.isMainShellPage() {
			d.setPage(pageRouting)
		}
	})
	u.Shortcut(anyui.Key('3'), anyui.Modifiers{Ctrl: true}, func() {
		if d.hasModalOpen() || d.hasNonToastOverlay(u) {
			return
		}
		if !d.view.NeedsSetup && d.isMainShellPage() {
			d.setPage(pageTests)
		}
	})
	u.Shortcut(anyui.Key('4'), anyui.Modifiers{Ctrl: true}, func() {
		if d.hasModalOpen() || d.hasNonToastOverlay(u) {
			return
		}
		if !d.view.NeedsSetup && d.isMainShellPage() {
			d.setPage(pageSettings)
		}
	})
	u.Shortcut(anyui.Key('5'), anyui.Modifiers{Ctrl: true}, func() {
		if d.hasModalOpen() || d.hasNonToastOverlay(u) {
			return
		}
		if !d.view.NeedsSetup && d.isMainShellPage() {
			d.setPage(pageLogs)
		}
	})
	u.Shortcut(anyui.Key('S'), anyui.Modifiers{Ctrl: true}, func() {
		if d.hasModalOpen() || d.hasNonToastOverlay(u) {
			return
		}
		if (d.page == pageRouting || d.page == pageServer) && !d.settingsLocked() {
			d.saveFormConfig()
		}
	})
	u.Shortcut(anyui.KeyLeft, anyui.Modifiers{Alt: true}, func() {
		if d.hasModalOpen() || d.hasNonToastOverlay(u) {
			return
		}
		d.navigateBack()
	})
}

func (d *desktop) signalVisibilityWake() {
	if d.visibilityWake == nil {
		return
	}
	select {
	case d.visibilityWake <- struct{}{}:
	default:
	}
}

func dashboardNonTrafficEqual(a, b dashboard) bool {
	a.SessionRx, a.SessionTx, a.RateRx, a.RateTx, a.TotalRx, a.TotalTx = 0, 0, 0, 0, 0, 0
	b.SessionRx, b.SessionTx, b.RateRx, b.RateTx, b.TotalRx, b.TotalTx = 0, 0, 0, 0, 0, 0
	return a == b
}

func (d *desktop) windowIsVisible() bool {
	hwnd := d.hwnd.Load()
	if hwnd == 0 {
		// In headless test harness without a native window handle, allow drawing normally.
		return true
	}
	visible, _, _ := isWindowVisible.Call(hwnd)
	if visible == 0 {
		return false
	}
	minimized, _, _ := isIconic.Call(hwnd)
	return minimized == 0
}

func (d *desktop) shouldRedrawUptime() bool {
	if !d.dashboardVisible.Load() {
		return false
	}
	hwnd := d.hwnd.Load()
	if hwnd == 0 {
		return false
	}
	visible, _, _ := isWindowVisible.Call(hwnd)
	if visible == 0 {
		return false
	}
	minimized, _, _ := isIconic.Call(hwnd)
	return minimized == 0
}

func (d *desktop) watchStatus(done <-chan struct{}, previous dashboard) {
	var uptimeTicker *time.Ticker
	var uptimeC <-chan time.Time
	syncTicker := func(phase string) {
		if phase == "ready" && d.shouldRedrawUptime() {
			if uptimeTicker == nil {
				uptimeTicker = time.NewTicker(time.Second)
				uptimeC = uptimeTicker.C
			}
			return
		}
		if uptimeTicker != nil {
			uptimeTicker.Stop()
			uptimeTicker = nil
			uptimeC = nil
		}
	}
	syncTicker(previous.Phase)
	defer func() {
		if uptimeTicker != nil {
			uptimeTicker.Stop()
		}
	}()
	changes := d.controller.changes()
	visWake := d.visibilityWake
	for {
		select {
		case <-done:
			return
		case <-visWake:
			syncTicker(previous.Phase)
		case <-changes:
			current := d.controller.status()
			if current != previous {
				visible := d.windowIsVisible()
				if !visible && dashboardNonTrafficEqual(current, previous) {
					// Skip full software UI redraws for traffic-only ticks while hidden to tray.
					continue
				}
				previous = current
				syncTicker(current.Phase)
				d.app.Dispatch(d.refreshStatus)
			}
		case <-uptimeC:
			if previous.Phase == "ready" && d.shouldRedrawUptime() {
				d.app.Dispatch(func() {})
			} else {
				syncTicker(previous.Phase)
			}
		}
	}
}

func (d *desktop) loadProfile() error {
	view, err := d.controller.viewProfile()
	if err != nil {
		return err
	}
	d.view, d.draft = view, view.Profile
	catalog := serviceCatalog(view.DomainCatalog)
	d.dns = newDomainEditor(groupDomains(d.draft.DNSDomains, catalog))
	d.proxy = newDomainEditor(groupDomains(d.draft.ProxyDomains, catalog))
	d.savedDNSList = d.dns.list()
	d.savedProxyList = d.proxy.list()
	d.routingDirty = false
	d.serverDirty = false
	d.shareKey = ""
	if d.routingTab == "" {
		d.routingTab = "dns"
	}
	return nil
}

func (d *desktop) refreshStatus() {
	prevPhase := d.state.Phase
	prevPublished := d.state.PublishedSeq
	d.state = d.controller.status()
	if prevPhase != d.state.Phase {
		d.tests.stop()
	}
	if d.state.PublishedSeq > prevPublished {
		if err := d.loadProfile(); err != nil {
			d.message = err.Error()
			d.messageIsErr = true
		}
	}
	if d.state.Phase == "ready" && prevPhase != "ready" {
		if d.state.ConnectedAt != "" {
			if parsed, err := time.Parse(time.RFC3339, d.state.ConnectedAt); err == nil {
				d.connectedAt = parsed
			} else {
				d.connectedAt = d.now()
			}
		} else {
			d.connectedAt = d.now()
		}
	} else if d.state.Phase != "ready" {
		d.connectedAt = time.Time{}
	}
	// Sync live traffic and connection time into the cached profile list.
	for i := range d.view.Profiles {
		if d.view.Profiles[i].Active {
			if d.state.TotalRx > d.view.Profiles[i].BytesRx {
				d.view.Profiles[i].BytesRx = d.state.TotalRx
			}
			if d.state.TotalTx > d.view.Profiles[i].BytesTx {
				d.view.Profiles[i].BytesTx = d.state.TotalTx
			}
			if d.state.ConnectedAt != "" {
				d.view.Profiles[i].LastConnectedAt = d.state.ConnectedAt
				d.view.ActiveLastConnected = d.state.ConnectedAt
			}
			d.view.ActiveBytesRx = d.view.Profiles[i].BytesRx
			d.view.ActiveBytesTx = d.view.Profiles[i].BytesTx
			break
		}
	}
	d.events.recordState(d.state, d.tr(), d.lang())
	if d.state.DisconnectSeq != d.lastDisconnectSeq {
		d.lastDisconnectSeq = d.state.DisconnectSeq
		d.notifyUnexpectedDisconnect(d.state.Message)
	}
	if d.state.NoticeSeq != d.lastNoticeSeq {
		d.lastNoticeSeq = d.state.NoticeSeq
		if d.state.Message != "" {
			d.showToast(localizeBackendMessage(d.lang(), d.state.Message), calloutKindForState(d.state), 0)
		}
	}
	d.finishSetup()
}

func (d *desktop) notifyUnexpectedDisconnect(detail string) {
	tr := d.tr()
	title := tr.NotifyDisconnectTitle
	body := normalizeNotificationText(localizeBackendMessage(d.lang(), detail))
	if body == "" {
		body = tr.NotifyDisconnectBody
	}
	if d.notifyDisconnect != nil {
		d.notifyDisconnect(title, body)
		return
	}
	if d.tray != nil {
		d.tray.notifyError(title, body)
	}
}

func (d *desktop) quit() {
	d.tests.stop()
	d.stopToastTimer()
	d.motion.stop()
	if d.tray != nil {
		d.tray.quitting.Store(true)
		d.tray.keepInTray.Store(false)
	}
	if d.app != nil {
		d.app.Quit()
	}
}

func (d *desktop) openQuitConfirm() {
	d.confirmQuitOpen = true
	d.pendingModalFocus = "modal-quit-cancel"
	d.pendingModalArmed = false
}

func (d *desktop) openClearLogsConfirm() {
	d.confirmClearLogsOpen = true
	d.pendingModalFocus = "modal-logs-cancel"
	d.pendingModalArmed = false
}

func (d *desktop) openRemoveGroupConfirm(listID string, idx int, name string, count int) {
	d.pendingRemoveList = listID
	d.pendingRemoveIdx = idx
	d.pendingRemoveName = name
	d.pendingRemoveCount = count
	d.confirmRemoveGroupOpen = true
	d.pendingModalFocus = "modal-rm-cancel"
	d.pendingModalArmed = false
}

func (d *desktop) openDeleteKeyConfirm(id, name string, active bool) {
	if d.protectDraft() {
		return
	}
	d.pendingDeleteKeyID = id
	d.pendingDeleteKeyName = name
	d.pendingDeleteKeyActive = active
	d.confirmDeleteKeyOpen = true
	d.pendingModalFocus = "modal-delkey-cancel"
	d.pendingModalArmed = false
}

func (d *desktop) requestQuit() {
	if d.protectDraft() {
		return
	}
	if d.state.CanStop {
		d.openQuitConfirm()
		return
	}
	d.quit()
}

func (d *desktop) home() {
	if d.view.NeedsSetup {
		d.setPage(pageWelcome)
		return
	}
	d.setPage(pageDashboard)
}

func (d *desktop) isMainShellPage() bool {
	switch d.page {
	case pageDashboard, pageRouting, pageTests, pageLogs, pageSettings, pageServer:
		return true
	default:
		return false
	}
}

func (d *desktop) hasModalOpen() bool {
	return d.confirmQuitOpen || d.confirmClearLogsOpen || d.confirmRemoveGroupOpen || d.confirmDeleteKeyOpen
}

func (d *desktop) runDialogAsync(fn func()) {
	if !d.dialogOpen.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer d.dialogOpen.Store(false)
		fn()
	}()
}

func (d *desktop) dispatchUI(fn func()) {
	if d.app != nil {
		d.app.Dispatch(fn)
		return
	}
	fn()
}

func (d *desktop) navigateBack() {
	if d.state.Task == "setup" {
		return
	}
	switch d.page {
	case pageRouting:
		d.routingCompactDetail = false
	case pageServer:
		if d.serverReturn != "" {
			d.setPage(d.serverReturn)
		} else {
			d.setPage(pageDashboard)
		}
	case pageHostChoice:
		d.shareKey = ""
		d.setup.installation = nil
		d.setup.message, d.setup.confirm = "", ""
		d.setup.clearCredentials()
		d.setPage(pageHost)
	case pageKey, pageHost:
		d.shareKey = ""
		sharing := d.setup.shareOnly
		ret := d.setup.returnPage
		d.resetSetup()
		if sharing {
			d.setPage(pageShare)
		} else if ret != "" {
			d.setPage(ret)
		} else {
			d.setPage(pageChoose)
		}
	case pageShare:
		d.shareKey = ""
		d.resetSetup()
		if d.shareReturn != "" {
			d.setPage(d.shareReturn)
		} else {
			d.setPage(pageSettings)
		}
	case pageRevoke:
		d.shareKey = ""
		d.resetSetup()
		d.setPage(pageShare)
	case pageDelete, pageRemove, pageRotateCert:
		d.shareKey = ""
		d.resetSetup()
		d.setPage(pageServer)
	case pageChoose:
		d.shareKey = ""
		d.resetSetup()
		d.home()
	}
}

func (d *desktop) changeProfile(action func() error) {
	if d.protectDraft() {
		return
	}
	d.message = ""
	d.messageIsErr = false
	if err := action(); err != nil {
		d.message = err.Error()
		d.messageIsErr = true
		d.events.add(anyui.LogError, localizeBackendMessage(d.lang(), err.Error()))
		return
	}
	if err := d.loadProfile(); err != nil {
		d.message = err.Error()
		d.messageIsErr = true
		d.events.add(anyui.LogError, localizeBackendMessage(d.lang(), err.Error()))
		return
	}
	d.resetSetup()
	d.home()
	d.refreshStatus()
}

func (d *desktop) setLanguage(u *anyui.UI, lang string) {
	lang = normalizeLanguage(lang)
	if d.preferences.Language == lang {
		return
	}
	prev := d.preferences.Language
	d.preferences.Language = lang
	d.preferencesErr = ""
	if err := setLanguage(lang); err != nil {
		d.preferences.Language = prev
		d.preferencesErr = err.Error()
		d.events.add(anyui.LogError, localizeBackendMessage(d.lang(), err.Error()))
		return
	}
	u.SetStrings(anyuiStringsFor(lang))
	if d.tray != nil {
		d.tray.setLanguage(lang)
	}
	u.RequestRedraw()
}

func (d *desktop) now() time.Time {
	if d.clock != nil {
		return d.clock()
	}
	return time.Now()
}

func (d *desktop) defaultModalFocusID() string {
	switch {
	case d.confirmQuitOpen:
		return "modal-quit-cancel"
	case d.confirmClearLogsOpen:
		return "modal-logs-cancel"
	case d.confirmRemoveGroupOpen:
		return "modal-rm-cancel"
	case d.confirmDeleteKeyOpen:
		return "modal-delkey-cancel"
	default:
		return ""
	}
}

func (d *desktop) draw(u *anyui.UI) {
	d.ui = u
	d.bindWindow(u)
	prevDashVis := d.dashboardVisible.Swap((d.page == pageDashboard || d.page == pageServer) && !d.view.NeedsSetup)
	if !prevDashVis && d.dashboardVisible.Load() {
		d.signalVisibilityWake()
	}
	d.motion.beginFrame(d.now())
	if d.drawnPage != d.page {
		d.drawnPage = d.page
		u.SetFocus("")
	}
	// Trap keyboard focus inside open confirmation modals before background widgets handle Enter.
	if d.hasModalOpen() {
		if fid := u.FocusID(); fid != "" && !strings.HasPrefix(fid, "modal-") {
			u.SetFocus(d.defaultModalFocusID())
		}
	}

	// Deep obsidian canvas background.
	u.Canvas().FillRect(u.CurrentAreaPx(), uiPalette.BgPrimary)

	renderContent := func() {
		if d.view.TestClient {
			d.drawTestClientBanner(u)
		}
		switch d.page {
		case pageWelcome:
			d.drawWelcome(u)
		case pageDashboard, pageRouting, pageTests, pageLogs, pageSettings, pageServer:
			d.drawMainShell(u)
		default:
			d.drawSetup(u)
		}
	}

	if d.frameless {
		u.DockTop(0, titleBarHeight, func() {
			d.drawTitleBar(u)
		}, renderContent)
		// Subtle 1px outer border when unmaximized to delineate dark window edges.
		if win := u.Window(); win == nil || !win.IsMaximized() {
			d.drawWindowFrame(u)
		}
	} else {
		renderContent()
	}

	if d.pendingModalArmed && d.pendingModalFocus != "" && d.hasModalOpen() {
		u.SetFocus(d.pendingModalFocus)
		d.pendingModalFocus = ""
		d.pendingModalArmed = false
	}
	d.drawToasts(u)
	d.drawModals(u)
	if d.hasModalOpen() {
		if fid := u.FocusID(); fid != "" && !strings.HasPrefix(fid, "modal-") {
			u.SetFocus(d.defaultModalFocusID())
			u.RequestRedraw()
		}
	}
	if d.pendingModalFocus != "" && d.hasModalOpen() {
		d.pendingModalArmed = true
		u.RequestRedraw()
	}
	d.motion.endFrame(d.app, d.done)
}

func (d *desktop) drawTitleBar(u *anyui.UI) {
	cfg := anyui.TitleBarConfig{
		HeightDp: titleBarHeight,
		RightContent: func() {
			if d.view.NeedsSetup {
				// Quick language switch on first-run welcome/wizard screens.
				u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, 4, titleBarHeight, func() {
					next := langEN
					label := "RU / EN"
					if d.lang() == langEN {
						next = langRU
						label = "EN / RU"
					}
					if uiButton(u, "title-lang", label, btnGhost, false,
						anyui.Height(24), anyui.FontSize(fontMicro), anyui.Padding(8), anyui.Radius(radiusXS)) {
						d.setLanguage(u, next)
					}
				})
			}
		},
	}
	u.TitleBar("main-titlebar", "NetBridge", cfg,
		anyui.Bg(uiPalette.BgPrimary),
		anyui.FontSize(fontCaption),
		anyui.TextColor(uiPalette.TextSecondary),
	)
}

func (d *desktop) drawWindowFrame(u *anyui.UI) {
	c := u.Canvas()
	if c == nil || c.Width <= 1 || c.Height <= 1 {
		return
	}
	w, h := c.Width, c.Height
	col := uiPalette.Border
	c.FillRect(anyui.Rect{X: 0, Y: 0, W: w, H: 1}, col)
	c.FillRect(anyui.Rect{X: 0, Y: h - 1, W: w, H: 1}, col)
	c.FillRect(anyui.Rect{X: 0, Y: 0, W: 1, H: h}, col)
	c.FillRect(anyui.Rect{X: w - 1, Y: 0, W: 1, H: h}, col)
	// Subtle 1px divider below titlebar
	tbPx := u.Scale(titleBarHeight).Int()
	if tbPx > 0 && tbPx < h {
		c.FillRect(anyui.Rect{X: 1, Y: tbPx, W: w - 2, H: 1}, uiPalette.BorderSubtle)
	}
}

func (d *desktop) drawTestClientBanner(u *anyui.UI) {
	tr := d.tr()
	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		c.FillRect(area, uiPalette.StatusWarningBg)
		c.FillRect(anyui.Rect{X: area.X, Y: area.Y + area.H - 1, W: area.W, H: 1}, uiPalette.StatusWarningBorder)
		box := dpRectFromPx(u, area)
		u.LayoutRect(box, func() {
			u.PaddingXY(14, 4, func() {
				u.RowFlex(spaceSM, 28,
					anyui.FlexItem{Weight: 1, Fn: func() {
						u.RowFlex(6, 28,
							anyui.FlexItem{FixedDp: 10, Fn: func() {
								u.CanvasView(func(c *anyui.Canvas, a anyui.Rect) {
									c.FillCircle(float32(a.X)+float32(a.W)/2, float32(a.Y)+float32(a.H)/2, u.ScaleF(3.5), uiPalette.StatusWarning)
								}, anyui.Width(10), anyui.Height(28))
							}},
							anyui.FlexItem{Weight: 1, Fn: func() {
								u.RowCentered(0, 28, func() {
									u.Label(tr.TestClientBanner, anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextPrimary),
										anyui.FillWidth(), anyui.Ellipsis())
								})
							}},
						)
					}},
					anyui.FlexItem{FixedDp: 148, Fn: func() {
						if uiButton(u, "return-primary", tr.TestClientExit, btnSecondary, false,
							anyui.FillWidth(), anyui.Height(26), anyui.FontSize(fontMicro), anyui.Padding(6)) {
							d.changeProfile(d.controller.returnToPrimary)
						}
					}},
				)
			})
		})
	}, anyui.FillWidth(), anyui.Height(36))
}
