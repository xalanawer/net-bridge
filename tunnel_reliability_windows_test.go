// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestStageVerifiedBinariesWithDestNamePurgesLegacySingBox(t *testing.T) {
	sourceDir := t.TempDir()
	runtimeDir := t.TempDir()

	payload := []byte("verified-sing-box-renamed-fixture")
	sum := fmt.Sprintf("%x", sha256.Sum256(payload))
	if err := os.WriteFile(filepath.Join(sourceDir, singBox.file), payload, 0600); err != nil {
		t.Fatal(err)
	}
	// Pre-plant legacy sing-box.exe and an attacker DLL in runtimeDir.
	legacyPath := filepath.Join(runtimeDir, singBox.file)
	if err := os.WriteFile(legacyPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	hijackPath := filepath.Join(runtimeDir, "dbghelp.dll")
	if err := os.WriteFile(hijackPath, []byte("malicious"), 0600); err != nil {
		t.Fatal(err)
	}

	files := []verifiedBinary{{name: singBox.file, destName: singBoxRuntimeFile, digest: sum}}
	if err := stageVerifiedBinaries(sourceDir, runtimeDir, files); err != nil {
		t.Fatalf("staging renamed binary failed: %v", err)
	}
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatal("legacy sing-box.exe was not purged from runtime directory")
	}
	if _, err := os.Stat(hijackPath); !os.IsNotExist(err) {
		t.Fatal("extraneous DLL was not purged from runtime directory")
	}
	stagedPath := filepath.Join(runtimeDir, singBoxRuntimeFile)
	staged, err := os.ReadFile(stagedPath)
	if err != nil || !bytes.Equal(staged, payload) {
		t.Fatalf("staged binary content mismatch: %v", err)
	}

	// Fast-path reuse should succeed without sourceDir.
	if err := stageVerifiedBinaries("", runtimeDir, files); err != nil {
		t.Fatalf("fast-path reuse failed for renamed binary: %v", err)
	}

	// Tampered source must be rejected before creating netbridge-sing-box.exe.
	freshRuntime := t.TempDir()
	if err := os.WriteFile(filepath.Join(sourceDir, singBox.file), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := stageVerifiedBinaries(sourceDir, freshRuntime, files); err == nil {
		t.Fatal("tampered binary was accepted")
	}
	if _, err := os.Stat(filepath.Join(freshRuntime, singBoxRuntimeFile)); !os.IsNotExist(err) {
		t.Fatal("tampered binary must never be written to runtime directory")
	}
}

func TestSetProcessDACLBlocksExternalTerminate(t *testing.T) {
	if os.Getenv("NB_DACL_SLEEP_HELPER") == "1" {
		time.Sleep(10 * time.Second)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestSetProcessDACLBlocksExternalTerminate$")
	cmd.Env = append(os.Environ(), "NB_DACL_SLEEP_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	// Apply a DACL granting only SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION (no PROCESS_TERMINATE)
	// to the current user SID, verifying setProcessDACL blocks OpenProcess(PROCESS_TERMINATE).
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sddl := fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x101000;;;%s)", user.User.Sid.String())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := setProcessDACL(uint32(cmd.Process.Pid), dacl); err != nil {
		t.Fatalf("setProcessDACL failed: %v", err)
	}
	runtime.KeepAlive(sd)

	// Always verify the applied process DACL via GetSecurityInfo (even when elevated in CI).
	queryHandle, openQueryErr := windows.OpenProcess(windows.READ_CONTROL, false, uint32(cmd.Process.Pid))
	if openQueryErr != nil {
		t.Fatalf("OpenProcess(READ_CONTROL) failed: %v", openQueryErr)
	}
	actualSD, secErr := windows.GetSecurityInfo(queryHandle, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	windows.CloseHandle(queryHandle)
	if secErr != nil {
		t.Fatalf("GetSecurityInfo failed: %v", secErr)
	}
	// SDDL renders well-known accounts using aliases (e.g. LA on CI).
	// Compare the SID and permissions together on the same binary ACE.
	actualACL, _, err := actualSD.DACL()
	if err != nil || actualACL == nil || actualACL.AceCount != 3 {
		t.Fatalf("unexpected process DACL %s: %v", actualSD.String(), err)
	}
	foundUser := false
	for i := uint16(0); i < actualACL.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(actualACL, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("unexpected ACE type %d", ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(user.User.Sid) && ace.Mask == windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION {
			foundUser = true
		}
	}
	runtime.KeepAlive(actualSD)
	if !foundUser {
		t.Fatalf("expected restricted user ACE in process DACL, got %s", actualSD.String())
	}

	if !windows.GetCurrentProcessToken().IsElevated() {
		h, openErr := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
		if h != 0 {
			windows.CloseHandle(h)
			t.Fatal("OpenProcess(PROCESS_TERMINATE) unexpectedly succeeded after DACL restriction")
		}
		if !errors.Is(openErr, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("expected ERROR_ACCESS_DENIED, got %v", openErr)
		}
	}
}

func makeExitError(t *testing.T, code int) error {
	t.Helper()
	if os.Getenv("NB_EXIT_CODE_HELPER") != "" {
		var wanted int
		fmt.Sscanf(os.Getenv("NB_EXIT_CODE_HELPER"), "%d", &wanted)
		os.Exit(wanted)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestFormatSingBoxExitErrorDiagnostics$")
	cmd.Env = append(os.Environ(), fmt.Sprintf("NB_EXIT_CODE_HELPER=%d", code))
	return cmd.Run()
}

func TestFormatSingBoxExitErrorDiagnostics(t *testing.T) {
	if os.Getenv("NB_EXIT_CODE_HELPER") != "" {
		var wanted int
		fmt.Sscanf(os.Getenv("NB_EXIT_CODE_HELPER"), "%d", &wanted)
		os.Exit(wanted)
	}

	exit1 := makeExitError(t, 1)
	if code, ok := processExitCode(exit1); !ok || code != 1 {
		t.Fatalf("processExitCode(exit1) = (%d, %v), want (1, true)", code, ok)
	}

	// 1. Empty log + exit code 1 -> clear external termination diagnostic.
	err := formatSingBoxExitError(exit1, "", false)
	if !strings.Contains(err.Error(), "код 1") || !strings.Contains(err.Error(), "сторонней программой") {
		t.Fatalf("unexpected empty-log error: %v", err)
	}

	// 2. Truncated verbose INFO/DEBUG log with no errors -> does not dump traffic chatter.
	verboseLog := "317325 7ms] dns: exchanged A app.example.com. 1440 IN A 203.0.113.10\n" +
		"INFO[7544] [1146564587 0ms] router: found process path: C:\\Program Files\\ExampleVendor\\ExampleApp\\Example.exe\n" +
		"DEBUG[7544] [1146564587 1ms] router: sniffed protocol: tls, domain: app.example.com\n" +
		"INFO[7544] [1655112748 1ms] outbound/direct[direct]: outbound connection to 198.51.100.3:443\n"
	err = formatSingBoxExitError(exit1, verboseLog, true)
	if strings.Contains(err.Error(), "app.example.com") || strings.Contains(err.Error(), "317325") {
		t.Fatalf("verbose traffic log leaked into error message: %v", err)
	}
	if !strings.Contains(err.Error(), "код 1") || !strings.Contains(err.Error(), "В журнале нет ошибок") {
		t.Fatalf("expected clean external-termination error, got: %v", err)
	}

	// 3. Actual FATAL error mixed with INFO/DEBUG -> preserves FATAL and exit code.
	fatalLog := "partial broken line\n" +
		"INFO[0000] starting\n" +
		"DEBUG[0000] loading config\n" +
		"FATAL[0000] start service: initialize inbound/tun[global]: access is denied\n"
	err = formatSingBoxExitError(exit1, fatalLog, true)
	if !strings.Contains(err.Error(), "код 1") || !strings.Contains(err.Error(), "FATAL[0000]") || strings.Contains(err.Error(), "partial broken line") {
		t.Fatalf("unexpected fatal diagnostic: %v", err)
	}

	// 4. Go panic -> preserves panic line and trace.
	panicLog := "INFO[0010] running\npanic: runtime error: invalid memory address\ngoroutine 1 [running]:\nmain.main()\n"
	err = formatSingBoxExitError(exit1, panicLog, false)
	if !strings.Contains(err.Error(), "panic: runtime error") || !strings.Contains(err.Error(), "goroutine 1") {
		t.Fatalf("panic trace was not preserved: %v", err)
	}

	// 5. NTSTATUS crash exit code formatting.
	if got := formatExitCode(int(int32(-1073741819))); got != "0xC0000005" {
		t.Fatalf("formatExitCode(0xC0000005) = %q", got)
	}
	crashErr := makeExitError(t, int(int32(-1073741819)))
	err = formatSingBoxExitError(crashErr, "", false)
	if !strings.Contains(err.Error(), "0xC0000005") || !strings.Contains(err.Error(), "системный сбой") {
		t.Fatalf("unexpected crash diagnostic: %v", err)
	}
}

func TestNotifyIconLayoutAndTextEncoding(t *testing.T) {
	if got := unsafe.Sizeof(notificationIcon{}); got != 976 {
		t.Fatalf("sizeof(notificationIcon) = %d, want 976 (Win64 NOTIFYICONDATAW)", got)
	}

	var short [10]uint16 // max 9 UTF-16 code units + NUL
	copyNotifyText(short[:], "Hello\r\n  world\tfrom\x00NetBridge")
	if short[len(short)-1] != 0 {
		t.Fatal("notification buffer is not NUL-terminated")
	}
	decoded := windows.UTF16ToString(short[:])
	if !strings.HasSuffix(decoded, "…") || len(utf16.Encode([]rune(decoded))) > len(short)-1 {
		t.Fatalf("unexpected truncated text: %q", decoded)
	}

	// Surrogate pair right at the truncation boundary (😀 is 2 UTF-16 units).
	var emojiBuf [5]uint16 // max 4 units: 3 kept + ellipsis; index 2..3 would split emoji at index 2!
	copyNotifyText(emojiBuf[:], "ab😀cd")
	if emojiBuf[len(emojiBuf)-1] != 0 {
		t.Fatal("emoji buffer is not NUL-terminated")
	}
	for _, u := range emojiBuf {
		if u >= 0xD800 && u <= 0xDFFF {
			t.Fatalf("unpaired UTF-16 surrogate left in buffer: %x", emojiBuf)
		}
	}
	if got := windows.UTF16ToString(emojiBuf[:]); got != "ab…" {
		t.Fatalf("surrogate boundary truncation = %q, want %q", got, "ab…")
	}
}

func TestUnexpectedDisconnectNotificationLifecycle(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "client.json")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	a := newController(cfg, path, work)
	defer a.close()

	type alert struct{ title, body string }
	var alerts []alert
	d := &desktop{
		controller:  a,
		preferences: appPreferences{Language: langRU},
		notifyDisconnect: func(title, body string) {
			alerts = append(alerts, alert{title, body})
		},
	}

	// 1. Failure during initial startup (never reached "ready") must NOT trigger disconnect alert.
	sStart := &session{Context: context.Background(), cancel: func() {}, done: make(chan struct{}), config: cfg}
	a.mu.Lock()
	a.run = sStart
	a.state.Phase = "starting"
	a.finishSessionLocked(sStart, cfg, errors.New("UAC отменён"), false)
	a.mu.Unlock()
	d.refreshStatus()
	if len(alerts) != 0 {
		t.Fatalf("startup error must not trigger unexpected disconnect alert: %+v", alerts)
	}

	// 2. Unexpected disconnect from active "ready" session triggers alert exactly once.
	sCrash := &session{Context: context.Background(), cancel: func() {}, done: make(chan struct{}), config: cfg}
	a.mu.Lock()
	a.run = sCrash
	a.state.Phase = "ready"
	a.state.Message = "Глобальный режим Windows включён"
	a.mu.Unlock()
	d.refreshStatus()

	a.mu.Lock()
	a.finishSessionLocked(sCrash, cfg, errors.New("sing-box неожиданно завершился (код 1).\nВ журнале нет ошибок."), false)
	a.mu.Unlock()

	d.refreshStatus()
	d.refreshStatus() // Second refresh must not duplicate notification.
	if len(alerts) != 1 {
		t.Fatalf("expected 1 disconnect alert, got %d: %+v", len(alerts), alerts)
	}
	if alerts[0].title != stringsRU.NotifyDisconnectTitle {
		t.Fatalf("RU alert title = %q, want %q", alerts[0].title, stringsRU.NotifyDisconnectTitle)
	}
	if !strings.Contains(alerts[0].body, "код 1") || strings.Contains(alerts[0].body, "\n") {
		t.Fatalf("unexpected RU alert body: %q", alerts[0].body)
	}

	// 3. Manual stop (even if cleanup returns an error) must NOT trigger unexpected disconnect alert.
	sManual := &session{Context: context.Background(), cancel: func() {}, done: make(chan struct{}), config: cfg}
	a.mu.Lock()
	a.run = sManual
	a.state.Phase = "ready"
	a.mu.Unlock()
	d.refreshStatus()

	a.mu.Lock()
	a.finishSessionLocked(sManual, config{Transport: "global"}, errors.New("cleanup warning"), true)
	a.mu.Unlock()
	d.refreshStatus()
	if len(alerts) != 1 {
		t.Fatalf("manual stop triggered unexpected alert: %+v", alerts)
	}

	// 4. English localization + fallback body when detail is empty.
	d.preferences.Language = langEN
	sEmpty := &session{Context: context.Background(), cancel: func() {}, done: make(chan struct{}), config: cfg}
	a.mu.Lock()
	a.run = sEmpty
	a.state.Phase = "ready"
	a.finishSessionLocked(sEmpty, cfg, errors.New("   "), false)
	a.mu.Unlock()
	d.refreshStatus()
	if len(alerts) != 2 {
		t.Fatalf("expected 2nd alert, got %d", len(alerts))
	}
	if alerts[1].title != stringsEN.NotifyDisconnectTitle || alerts[1].body != stringsEN.NotifyDisconnectBody {
		t.Fatalf("EN fallback alert mismatch: %+v", alerts[1])
	}
}
