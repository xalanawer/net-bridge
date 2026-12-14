// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const directProxyFlags = 1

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
	direct := uint32(directProxyFlags)
	if _, err := systemProxyFlags(&direct); err != nil {
		return nil, errors.Join(err, restoreSystemProxy(work))
	}
	return func() error { return restoreSystemProxy(work) }, nil
}

func restoreSystemProxy(work string) error {
	if err := validateLocalToolsDir(work); err != nil {
		return err
	}
	return restoreProxySnapshot(filepath.Join(work, "proxy-flags.before"), systemProxyFlags)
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
