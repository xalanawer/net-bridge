// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

//go:generate go run ./scripts/genwinres.go -ico ui/utils/icon.ico -manifest scripts/NetBridge.manifest -version 0.2.0 -out netbridge_windows_amd64.syso

const (
	// Offset well above WM_APP+1 (0x8001) used internally by AnyUI WakeUp().
	trayMessage         = 0x8042
	wmClose             = 0x0010
	wmQueryEndSession   = 0x0011
	wmEndSession        = 0x0016
	wmContextMenu       = 0x007b
	wmNCDestroy         = 0x0082
	ninSelect           = 0x0400
	ninKeySelect        = 0x0401
	ninBalloonUserClick = 0x0405
	trayNotification    = 1
	menuOpen            = 1
	menuToggle          = 2
	menuQuit            = 3
	shellAdd            = 0
	shellModify         = 1
	shellDelete         = 2
	shellSetVersion     = 4
	nifInfo             = 0x00000010
	niifError           = 0x00000003
	notifyIconVersion   = 4
)

var (
	trayUser32            = windows.NewLazySystemDLL("user32.dll")
	trayShell32           = windows.NewLazySystemDLL("shell32.dll")
	commonControls        = windows.NewLazySystemDLL("comctl32.dll")
	showWindowProc        = trayUser32.NewProc("ShowWindow")
	setForegroundWindow   = trayUser32.NewProc("SetForegroundWindow")
	isIconic              = trayUser32.NewProc("IsIconic")
	isWindowVisible       = trayUser32.NewProc("IsWindowVisible")
	loadIcon              = trayUser32.NewProc("LoadIconW")
	loadIconImage         = trayUser32.NewProc("LoadImageW")
	getSystemMetrics      = trayUser32.NewProc("GetSystemMetrics")
	sendWindowMessage     = trayUser32.NewProc("SendMessageW")
	registerWindowMessage = trayUser32.NewProc("RegisterWindowMessageW")
	allowWindowMessage    = trayUser32.NewProc("ChangeWindowMessageFilterEx")
	findWindow            = trayUser32.NewProc("FindWindowW")
	postWindowMessage     = trayUser32.NewProc("PostMessageW")
	createPopupMenu       = trayUser32.NewProc("CreatePopupMenu")
	appendMenu            = trayUser32.NewProc("AppendMenuW")
	trackPopupMenu        = trayUser32.NewProc("TrackPopupMenu")
	destroyMenu           = trayUser32.NewProc("DestroyMenu")
	getCursorPos          = trayUser32.NewProc("GetCursorPos")
	notifyIcon            = trayShell32.NewProc("Shell_NotifyIconW")
	setWindowSubclass     = commonControls.NewProc("SetWindowSubclass")
	removeWindowSubclass  = commonControls.NewProc("RemoveWindowSubclass")
	defSubclassProc       = commonControls.NewProc("DefSubclassProc")
	getWindowRect         = trayUser32.NewProc("GetWindowRect")
	setWindowPos          = trayUser32.NewProc("SetWindowPos")
	monitorFromWindow     = trayUser32.NewProc("MonitorFromWindow")
	getMonitorInfo        = trayUser32.NewProc("GetMonitorInfoW")
	shutdownBlockCreate   = trayUser32.NewProc("ShutdownBlockReasonCreate")
	shutdownBlockDestroy  = trayUser32.NewProc("ShutdownBlockReasonDestroy")
)

type notificationIcon struct {
	size             uint32
	window           uintptr
	id, flags        uint32
	callback         uint32
	icon             uintptr
	tip              [128]uint16
	state, stateMask uint32
	info             [256]uint16
	version          uint32
	infoTitle        [64]uint16
	infoFlags        uint32
	guid             windows.GUID
	balloonIcon      uintptr
}

type trayWindow struct {
	onInstallerClose                                         func() bool
	hwnd, callback, showMessage, quitMessage, taskbarMessage uintptr
	icon                                                     notificationIcon
	added                                                    bool
	keepInTray                                               atomic.Bool
	quitting                                                 atomic.Bool
	lang                                                     atomic.Value
	controller                                               *controller
	quit                                                     func()
	onShow                                                   func()
	onHide                                                   func()
	onCloseRequest                                           func() bool
	needsSetup                                               func() bool
}

func registeredMessage(name string) uintptr {
	value, _ := windows.UTF16PtrFromString(name)
	id, _, _ := registerWindowMessage.Call(uintptr(unsafe.Pointer(value)))
	return id
}

func showExistingWindow() bool {
	class, _ := windows.UTF16PtrFromString("AnyUIMainWindowClass")
	title, _ := windows.UTF16PtrFromString("NetBridge")
	message := registeredMessage("NetBridge.ShowWindow")
	if message == 0 {
		return false
	}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		hwnd, _, _ := findWindow.Call(uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)))
		if hwnd != 0 {
			ok, _, _ := postWindowMessage.Call(hwnd, message, 0, 0)
			if ok != 0 {
				return true
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func newTrayWindow(hwnd uintptr, a *controller, keepInTray bool, language string, quit func()) (*trayWindow, error) {
	t := &trayWindow{hwnd: hwnd, controller: a, quit: quit}
	t.keepInTray.Store(keepInTray)
	t.lang.Store(normalizeLanguage(language))
	t.showMessage = registeredMessage("NetBridge.ShowWindow")
	t.quitMessage = registeredMessage("NetBridge.Quit")
	t.taskbarMessage = registeredMessage("TaskbarCreated")
	icon := setApplicationIcons(hwnd)
	label, _ := windows.UTF16FromString("NetBridge")
	t.icon = notificationIcon{window: hwnd, id: trayNotification, flags: 0x87, callback: trayMessage, icon: icon, version: notifyIconVersion}
	t.icon.size = uint32(unsafe.Sizeof(t.icon))
	copy(t.icon.tip[:], label)
	t.callback = windows.NewCallback(t.windowProc)
	ok, _, err := setWindowSubclass.Call(hwnd, t.callback, 1, 0)
	if ok == 0 {
		return nil, fmt.Errorf("не удалось настроить сворачивание NetBridge: %w", err)
	}
	if t.showMessage != 0 {
		allowWindowMessage.Call(hwnd, t.showMessage, 1, 0)
	}
	if t.quitMessage != 0 {
		allowWindowMessage.Call(hwnd, t.quitMessage, 1, 0)
	}
	if t.taskbarMessage != 0 {
		// Ensure Explorer restart restores the tray icon even when NetBridge runs elevated.
		allowWindowMessage.Call(hwnd, t.taskbarMessage, 1, 0)
	}
	t.addIcon()
	return t, nil
}

func centerWindow(hwnd uintptr) {
	type rect struct{ left, top, right, bottom int32 }
	var current rect
	if ok, _, _ := getWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&current))); ok == 0 {
		return
	}
	w, h := current.right-current.left, current.bottom-current.top
	if w <= 0 || h <= 0 {
		return
	}
	var info struct {
		size          uint32
		monitor, work rect
		flags         uint32
	}
	info.size = uint32(unsafe.Sizeof(info))
	monitor, _, _ := monitorFromWindow.Call(hwnd, 2) // MONITOR_DEFAULTTONEAREST
	if ok, _, _ := getMonitorInfo.Call(monitor, uintptr(unsafe.Pointer(&info))); ok != 0 {
		workWidth, workHeight := info.work.right-info.work.left, info.work.bottom-info.work.top
		w, h = min(w, workWidth), min(h, workHeight)
		x, y := info.work.left+(workWidth-w)/2, info.work.top+(workHeight-h)/2
		const flags = 0x0010 | 0x0004 // SWP_NOACTIVATE | SWP_NOZORDER
		setWindowPos.Call(hwnd, 0, uintptr(x), uintptr(y), uintptr(w), uintptr(h), flags)
	}
}

func (t *trayWindow) setLanguage(language string) {
	t.lang.Store(normalizeLanguage(language))
}

func (t *trayWindow) strings() *uiStrings {
	if v, ok := t.lang.Load().(string); ok && v == langEN {
		return &stringsEN
	}
	return &stringsRU
}

func setApplicationIcons(hwnd uintptr) uintptr {
	const resourceID = 1 // The first icon group generated from icon.ico.
	const wmSetIcon = 0x0080
	var module windows.Handle
	var small, large uintptr
	if windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &module) == nil {
		width, _, _ := getSystemMetrics.Call(49)  // SM_CXSMICON
		height, _, _ := getSystemMetrics.Call(50) // SM_CYSMICON
		small, _, _ = loadIconImage.Call(uintptr(module), resourceID, 1, width, height, 0x8000)
		large, _, _ = loadIcon.Call(uintptr(module), resourceID)
	}
	if large == 0 {
		large, _, _ = loadIcon.Call(0, 32512) // IDI_APPLICATION
	}
	if small == 0 {
		small = large
	}
	sendWindowMessage.Call(hwnd, wmSetIcon, 0, small)
	sendWindowMessage.Call(hwnd, wmSetIcon, 1, large)
	return small
}

func (t *trayWindow) addIcon() {
	ok, _, _ := notifyIcon.Call(shellAdd, uintptr(unsafe.Pointer(&t.icon)))
	t.added = ok != 0
	if t.added {
		notifyIcon.Call(shellSetVersion, uintptr(unsafe.Pointer(&t.icon)))
	}
}

func normalizeNotificationText(text string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(text, "\x00", " ")), " ")
}

func copyNotifyText(dst []uint16, text string) {
	if len(dst) == 0 {
		return
	}
	for i := range dst {
		dst[i] = 0
	}
	text = normalizeNotificationText(text)
	if text == "" {
		return
	}
	maxUnits := len(dst) - 1
	encoded := utf16.Encode([]rune(text))
	if len(encoded) <= maxUnits {
		copy(dst, encoded)
		return
	}
	if maxUnits == 0 {
		return
	}
	// Reserve one UTF-16 unit for '…' and avoid splitting a surrogate pair.
	cut := maxUnits - 1
	if cut > 0 && encoded[cut-1] >= 0xD800 && encoded[cut-1] <= 0xDBFF {
		cut--
	}
	copy(dst, encoded[:cut])
	dst[cut] = 0x2026
}

func (t *trayWindow) notifyError(title, body string) bool {
	if t == nil {
		return false
	}
	if !t.added {
		t.addIcon()
	}
	if !t.added {
		return false
	}
	n := t.icon
	n.flags = nifInfo
	n.infoFlags = niifError
	copyNotifyText(n.infoTitle[:], title)
	copyNotifyText(n.info[:], body)
	if n.info[0] == 0 {
		return false
	}
	ok, _, _ := notifyIcon.Call(shellModify, uintptr(unsafe.Pointer(&n)))
	return ok != 0
}

func (t *trayWindow) detach() {
	if t.added {
		notifyIcon.Call(shellDelete, uintptr(unsafe.Pointer(&t.icon)))
		runtime.KeepAlive(&t.icon)
		t.added = false
	}
	if t.callback != 0 {
		removeWindowSubclass.Call(t.hwnd, t.callback, 1)
		t.callback = 0
	}
}

func (t *trayWindow) show() {
	minimized, _, _ := isIconic.Call(t.hwnd)
	if minimized != 0 {
		showWindowProc.Call(t.hwnd, windows.SW_RESTORE)
	} else {
		showWindowProc.Call(t.hwnd, windows.SW_SHOW)
	}
	setForegroundWindow.Call(t.hwnd)
	if t.onShow != nil {
		t.onShow()
	}
}

func (t *trayWindow) shouldInterceptClose(hwnd uintptr) bool {
	if t.quitting.Load() {
		return false
	}
	if t.added && t.keepInTray.Load() {
		if hwnd != 0 {
			showWindowProc.Call(hwnd, windows.SW_HIDE)
		}
		if t.onHide != nil {
			t.onHide()
		}
		return true
	}
	// onCloseRequest returns true when it intercepts closing (e.g. to open a confirmation modal).
	if t.onCloseRequest != nil && t.onCloseRequest() {
		return true
	}
	return false
}

func (t *trayWindow) windowProc(hwnd, message, wParam, lParam, _, _ uintptr) uintptr {
	switch {
	case message == wmQueryEndSession:
		// Acknowledge Windows logoff / reboot / Restart Manager cleanly.
		return 1
	case message == wmEndSession:
		if wParam != 0 {
			reason, _ := windows.UTF16PtrFromString("Restoring Windows network settings")
			if shutdownBlockCreate.Find() == nil {
				_, _, _ = shutdownBlockCreate.Call(hwnd, uintptr(unsafe.Pointer(reason)))
				runtime.KeepAlive(reason)
			}
			// Restore user-session WinINet proxy immediately first (<50ms), then
			// synchronously tear down active TUN and NRPT before OS exits.
			if t.controller != nil {
				t.controller.mu.Lock()
				rootWork := t.controller.rootWork
				t.controller.mu.Unlock()
				if rootWork != "" {
					_ = restoreSystemProxy(rootWork)
				}
				t.controller.close()
			}
			if shutdownBlockDestroy.Find() == nil {
				_, _, _ = shutdownBlockDestroy.Call(hwnd)
			}
			if t.quit != nil {
				t.quit()
			}
		}
		return 0
	case t.quitMessage != 0 && message == t.quitMessage:
		// wParam == 1 comes from the installer/uninstaller and must cleanly
		// stop the active TUN session and exit instead of blocking on a modal.
		intercept := t.onCloseRequest
		if wParam == 1 {
			intercept = t.onInstallerClose
		}
		if t.quit != nil && (intercept == nil || !intercept()) {
			t.quit()
		}
		return 0
	case message == wmClose:
		if t.shouldInterceptClose(hwnd) {
			return 0
		}
	case message == wmNCDestroy:
		t.detach()
	case message == trayMessage:
		switch uint16(lParam) {
		case ninSelect, ninKeySelect, ninBalloonUserClick:
			t.show()
		case wmContextMenu:
			t.openMenu()
		}
		return 0
	case t.showMessage != 0 && message == t.showMessage:
		t.show()
		return 0
	case t.taskbarMessage != 0 && message == t.taskbarMessage:
		t.addIcon()
		return 0
	}
	ret, _, _ := defSubclassProc.Call(hwnd, message, wParam, lParam)
	return ret
}

func (t *trayWindow) openMenu() {
	menu, _, _ := createPopupMenu.Call()
	if menu == 0 {
		return
	}
	defer destroyMenu.Call(menu)
	tr := t.strings()
	status := t.controller.status()
	active := status.CanStop
	needsSetup := t.needsSetup != nil && t.needsSetup()
	action := tr.TrayConnect
	if active {
		action = tr.TrayDisconnect
	}
	var toggleFlags uintptr
	if !active && (needsSetup || status.Phase == "stopping" || status.Task != "") {
		toggleFlags = 0x1 // MF_GRAYED
	}
	for _, entry := range []struct {
		id, flags uintptr
		label     string
	}{{menuOpen, 0, tr.TrayOpen}, {menuToggle, toggleFlags, action}, {menuQuit, 0, tr.TrayQuit}} {
		label, _ := windows.UTF16PtrFromString(entry.label)
		appendMenu.Call(menu, entry.flags, entry.id, uintptr(unsafe.Pointer(label)))
		runtime.KeepAlive(label)
	}
	var point struct{ x, y int32 }
	getCursorPos.Call(uintptr(unsafe.Pointer(&point)))
	runtime.KeepAlive(&point)
	setForegroundWindow.Call(t.hwnd)
	command, _, _ := trackPopupMenu.Call(menu, 0x102, uintptr(point.x), uintptr(point.y), 0, t.hwnd, 0)
	postWindowMessage.Call(t.hwnd, 0, 0, 0)
	switch command {
	case menuOpen:
		t.show()
	case menuToggle:
		// Re-read current status after modal menu loop returns to avoid acting on stale state.
		nowStatus := t.controller.status()
		if nowStatus.CanStop {
			t.controller.stop()
		} else if (t.needsSetup == nil || !t.needsSetup()) && nowStatus.Task == "" && nowStatus.Phase != "stopping" {
			if err := t.controller.startSaved(); err != nil {
				t.controller.reportStartError(err)
				t.show()
			}
		}
	case menuQuit:
		if t.onCloseRequest == nil || !t.onCloseRequest() {
			t.quit()
		}
	}
}
