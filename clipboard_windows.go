// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	clipUser32                   = windows.NewLazySystemDLL("user32.dll")
	clipKernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procOpenClipboard            = clipUser32.NewProc("OpenClipboard")
	procCloseClipboard           = clipUser32.NewProc("CloseClipboard")
	procEmptyClipboard           = clipUser32.NewProc("EmptyClipboard")
	procGetClipboardData         = clipUser32.NewProc("GetClipboardData")
	procSetClipboardData         = clipUser32.NewProc("SetClipboardData")
	procRegisterClipboardFormatW = clipUser32.NewProc("RegisterClipboardFormatW")
	procGlobalAlloc              = clipKernel32.NewProc("GlobalAlloc")
	procGlobalFree               = clipKernel32.NewProc("GlobalFree")
	procGlobalSize               = clipKernel32.NewProc("GlobalSize")
	procGlobalLock               = clipKernel32.NewProc("GlobalLock")
	procGlobalUnlock             = clipKernel32.NewProc("GlobalUnlock")
	procRtlMoveMemory            = clipKernel32.NewProc("RtlMoveMemory")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

func openClipboardWithRetry(owner uintptr) bool {
	for i := 0; i < 4; i++ {
		if ok, _, _ := procOpenClipboard.Call(owner); ok != 0 {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func clipboardAccessKey() (string, error) {
	text, err := clipboardText(inviteTextLimit + 1)
	if err != nil {
		return "", err
	}
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, accessKeyPrefix) || len(text) > inviteTextLimit {
		return "", errors.New("в буфере обмена нет ключа NetBridge")
	}
	return text, nil
}

func clipboardText(maxUnits int) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if !openClipboardWithRetry(0) {
		return "", errors.New("буфер обмена занят. Вставьте ключ через Ctrl+V")
	}
	defer procCloseClipboard.Call()
	handle, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if handle == 0 {
		return "", errors.New("в буфере обмена нет текста")
	}
	size, _, _ := procGlobalSize.Call(handle)
	if size < 2 {
		return "", errors.New("в буфере обмена нет текста")
	}
	memory, _, _ := procGlobalLock.Call(handle)
	if memory == 0 {
		return "", errors.New("не удалось открыть текст из буфера обмена")
	}
	defer procGlobalUnlock.Call(handle)

	totalUnits := int(size / 2)
	scanUnits := min(totalUnits, maxUnits+1)
	units := make([]uint16, scanUnits)
	defer clear(units)
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&units[0])), memory, uintptr(len(units)*2))

	nulIdx := -1
	for i, u := range units {
		if u == 0 {
			nulIdx = i
			break
		}
	}
	if nulIdx < 0 && totalUnits > maxUnits {
		return "", errors.New("текст в буфере обмена слишком большой")
	}
	if nulIdx > maxUnits {
		return "", errors.New("текст в буфере обмена слишком большой")
	}
	if nulIdx >= 0 {
		units = units[:nulIdx]
	}
	return windows.UTF16ToString(units), nil
}

func setClipboardTextWithOwner(owner uintptr, text string, sensitive bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if !openClipboardWithRetry(owner) {
		return errors.New("буфер обмена занят")
	}
	defer procCloseClipboard.Call()
	if ok, _, _ := procEmptyClipboard.Call(); ok == 0 {
		return errors.New("не удалось очистить буфер обмена")
	}

	encoded := append(utf16.Encode([]rune(text)), 0)
	defer clear(encoded)
	byteLen := uintptr(len(encoded) * 2)
	mem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if mem == 0 {
		return errors.New("не удалось выделить память для буфера обмена")
	}
	ptr, _, _ := procGlobalLock.Call(mem)
	if ptr == 0 {
		procGlobalFree.Call(mem)
		return errors.New("не удалось записать текст в буфер обмена")
	}
	procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&encoded[0])), byteLen)
	procGlobalUnlock.Call(mem)
	if res, _, _ := procSetClipboardData.Call(cfUnicodeText, mem); res == 0 {
		procGlobalFree.Call(mem)
		return errors.New("не удалось поместить текст в буфер обмена")
	}
	if !sensitive {
		return nil
	}

	// Best-effort exclusion from Windows 10/11 Clipboard History and Cloud Sync.
	for _, formatName := range []string{
		"ExcludeClipboardContentFromMonitorProcessing",
		"CanIncludeInClipboardHistory",
		"CanUploadToCloudClipboard",
	} {
		namePtr, err := windows.UTF16PtrFromString(formatName)
		if err != nil {
			continue
		}
		fmtID, _, _ := procRegisterClipboardFormatW.Call(uintptr(unsafe.Pointer(namePtr)))
		if fmtID == 0 {
			continue
		}
		flagMem, _, _ := procGlobalAlloc.Call(gmemMoveable, 4)
		if flagMem == 0 {
			continue
		}
		flagPtr, _, _ := procGlobalLock.Call(flagMem)
		if flagPtr != 0 {
			var zero uint32
			procRtlMoveMemory.Call(flagPtr, uintptr(unsafe.Pointer(&zero)), 4)
			procGlobalUnlock.Call(flagMem)
			if res, _, _ := procSetClipboardData.Call(fmtID, flagMem); res == 0 {
				procGlobalFree.Call(flagMem)
			}
		} else {
			procGlobalFree.Call(flagMem)
		}
	}
	return nil
}
