// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	directProxyFlags      = 1
	proxyRecoverRunOnce   = `Software\Microsoft\Windows\CurrentVersion\RunOnce`
	proxyRecoverValueName = "NetBridgeProxyRecover"
)

// INTERNET_PER_CONN_FLAGS supports DIRECT, PROXY, AUTO_PROXY_URL, AUTO_DETECT.
func validProxyFlags(flags uint32) bool {
	return flags != 0 && flags&^uint32(0x0f) == 0
}

var wininet = windows.NewLazySystemDLL("wininet.dll")
var queryInternetOption = wininet.NewProc("InternetQueryOptionW")
var setInternetOption = wininet.NewProc("InternetSetOptionW")

type internetConnectionOption struct {
	id    uint32
	value uintptr
}

type internetConnectionOptions struct {
	size       uint32
	connection *uint16
	count      uint32
	errorIndex uint32
	options    *internetConnectionOption
}

func systemProxyFlags(newFlags *uint32) (uint32, error) {
	const connectionOptions = 75
	option := internetConnectionOption{id: 1}
	options := internetConnectionOptions{count: 1, options: &option}
	options.size = uint32(unsafe.Sizeof(options))
	if newFlags != nil {
		option.value = uintptr(*newFlags)
		success, _, err := setInternetOption.Call(0, connectionOptions, uintptr(unsafe.Pointer(&options)), uintptr(options.size))
		if success == 0 {
			return 0, err
		}
		setInternetOption.Call(0, 39, 0, 0) // Settings changed.
		setInternetOption.Call(0, 37, 0, 0) // Refresh.
		return *newFlags, nil
	}
	// Prefer INTERNET_PER_CONN_FLAGS_UI to preserve the auto-detect setting
	// even when auto-discovery has failed for the current network.
	for _, id := range []uint32{10, 1} {
		option.id = id
		size := options.size
		success, _, err := queryInternetOption.Call(0, connectionOptions, uintptr(unsafe.Pointer(&options)), uintptr(unsafe.Pointer(&size)))
		if success != 0 {
			return uint32(option.value), nil
		}
		if id == 1 {
			return 0, err
		}
	}
	return 0, errors.New("не удалось прочитать флаги системного прокси")
}

func suspendSystemProxy(work string) (func() error, error) {
	if err := validateLocalToolsDir(work); err != nil {
		return nil, err
	}
	if err := restoreSystemProxy(work); err != nil {
		return nil, err
	}
	before, err := systemProxyFlags(nil)
	if err != nil {
		return nil, err
	}
	if before == directProxyFlags {
		return func() error { return nil }, nil
	}
	if !validProxyFlags(before) {
		return nil, errors.New("неизвестные флаги системного прокси")
	}
	path := filepath.Join(work, "proxy-flags.before")
	if err := writeFileAtomicSafe(path, []byte(strconv.FormatUint(uint64(before), 10)), false); err != nil {
		return nil, err
	}
	if err := armProxyRecoveryRunOnce(); err != nil {
		return nil, errors.Join(errors.New("не удалось зарегистрировать восстановление прокси Windows"), err, restoreSystemProxy(work))
	}
	finish, err := startProxyGuard()
	if err != nil {
		return nil, errors.Join(err, restoreSystemProxy(work))
	}
	restore := func() error {
		err := restoreSystemProxy(work)
		return errors.Join(err, finish(err == nil))
	}
	direct := uint32(directProxyFlags)
	if _, err := systemProxyFlags(&direct); err != nil {
		return nil, errors.Join(err, restore())
	}
	return restore, nil
}

// armProxyRecoveryRunOnce registers a one-shot per-user recovery command in
// HKCU\...\RunOnce so an ungraceful OS shutdown or simultaneous termination of
// both NetBridge and its proxy guard still restores WinINet on next logon.
func armProxyRecoveryRunOnce() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := validateLocalToolsDir(filepath.Dir(exe)); err != nil {
		return err
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, proxyRecoverRunOnce, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetStringValue(proxyRecoverValueName, `"`+exe+`" --recover-proxy --quiet`)
}

func clearProxyRecoveryRunOnce() {
	key, err := registry.OpenKey(registry.CURRENT_USER, proxyRecoverRunOnce, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer key.Close()
	_ = key.DeleteValue(proxyRecoverValueName)
}

func restoreSystemProxy(work string) error {
	if err := validateLocalToolsDir(work); err != nil {
		return err
	}
	err := restoreProxySnapshot(filepath.Join(work, "proxy-flags.before"), systemProxyFlags)
	if err == nil {
		clearProxyRecoveryRunOnce()
	}
	return err
}

func runRecoverProxy() error {
	if tunnelInterfaceReady() {
		return nil
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	root := filepath.Join(cache, "NetBridge")
	var lastErr error
	for range 4 {
		if tunnelInterfaceReady() {
			return nil
		}
		if err := restoreSystemProxy(root); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(400 * time.Millisecond)
	}
	return lastErr
}

func restoreProxySnapshot(path string, flags func(*uint32) (uint32, error)) error {
	if err := validateLocalToolsDir(filepath.Dir(path)); err != nil {
		return err
	}
	data, err := readRegularFileSafe(path, 64)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if errors.Is(err, errInvalidSnapshotFile) {
		return quarantineSnapshot(path)
	}
	if err != nil {
		// A temporary sharing violation must not destroy the only recovery copy.
		return err
	}
	saved, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
	if err != nil || !validProxyFlags(uint32(saved)) {
		return quarantineSnapshot(path)
	}
	current, err := flags(nil)
	if err != nil {
		return err
	}
	if current == directProxyFlags {
		previous := uint32(saved)
		if _, err := flags(&previous); err != nil {
			return err
		}
	}
	return safeRemoveFile(path)
}

// The guard runs under the desktop user's token (UAC may use a different
// account). EOF without a clean handoff signals an interrupted restoration.
func startProxyGuard() (func(bool) error, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "--proxy-guard", "--quiet")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	pipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		pipe.Close()
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return func(ok bool) error {
		if ok {
			_, _ = pipe.Write([]byte{1})
		}
		_ = pipe.Close()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			return errors.New("превышено время восстановления прокси")
		}
	}, nil
}

func runProxyGuard() error {
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	root := filepath.Join(cache, "NetBridge")
	path := filepath.Join(root, "proxy-flags.before")
	file, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var b [1]byte
	if _, err := io.ReadFull(os.Stdin, b[:]); err == nil && b[0] == 1 {
		return nil
	}
	for range 6 {
		current, e := os.Stat(path)
		if errors.Is(e, os.ErrNotExist) || (e == nil && !os.SameFile(current, file)) {
			clearProxyRecoveryRunOnce()
			return nil
		}
		if err = restoreSystemProxy(root); err == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err
}
