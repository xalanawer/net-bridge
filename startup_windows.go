// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"
)

const (
	runKey             = `Software\Microsoft\Windows\CurrentVersion\Run`
	startupApprovedKey = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
	preferencesKey     = `Software\NetBridge`
	startupValue       = "NetBridge"
)

type appPreferences struct {
	RouteLogging bool   `json:"routeLogging"`
	Startup      bool   `json:"startup"`
	KeepInTray   bool   `json:"keepInTray"`
	Language     string `json:"language"`
}

func startupApprovedDisabled() bool {
	key, err := registry.OpenKey(registry.CURRENT_USER, startupApprovedKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	raw, _, err := key.GetBinaryValue(startupValue)
	if err != nil || len(raw) == 0 {
		return false
	}
	// Windows Task Manager marks disabled startup apps with odd state byte (0x03/0x05/0x07),
	// while enabled entries use even values (0x02/0x06).
	return raw[0]&1 == 1
}

func clearStartupApproved() {
	key, err := registry.OpenKey(registry.CURRENT_USER, startupApprovedKey, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer key.Close()
	_ = key.DeleteValue(startupValue)
}

func startupCommandMatchesExecutable(command, executable string) bool {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" || executable == "" {
		return false
	}
	var target string
	if strings.HasPrefix(trimmed, `"`) {
		if end := strings.Index(trimmed[1:], `"`); end >= 0 {
			target = trimmed[1 : 1+end]
		}
	} else {
		target, _, _ = strings.Cut(trimmed, " ")
	}
	if target == "" {
		return false
	}
	return strings.EqualFold(filepath.Clean(target), filepath.Clean(executable))
}

func preferences() (appPreferences, error) {
	p := appPreferences{KeepInTray: true, Language: langRU}
	key, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err == nil {
		value, _, readErr := key.GetStringValue(startupValue)
		key.Close()
		if readErr == nil && value != "" && !startupApprovedDisabled() {
			if exe, exeErr := os.Executable(); exeErr == nil {
				p.Startup = startupCommandMatchesExecutable(value, exe)
			} else {
				p.Startup = true
			}
		}
	} else if !errors.Is(err, registry.ErrNotExist) {
		return p, err
	}

	key, err = registry.OpenKey(registry.CURRENT_USER, preferencesKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue("KeepInTray")
	if err == nil {
		p.KeepInTray = value != 0
	} else if !errors.Is(err, registry.ErrNotExist) {
		return p, err
	}
	logging, _, logErr := key.GetIntegerValue("RouteLogging")
	if logErr == nil {
		p.RouteLogging = logging == 1
	} else if !errors.Is(logErr, registry.ErrNotExist) {
		return p, logErr
	}
	lang, _, langErr := key.GetStringValue("Language")
	if langErr == nil {
		p.Language = normalizeLanguage(lang)
	} else if !errors.Is(langErr, registry.ErrNotExist) {
		return p, langErr
	}
	return p, nil
}

func setLanguage(lang string) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, preferencesKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetStringValue("Language", normalizeLanguage(lang))
}

func setKeepInTray(enabled bool) error { return setBoolPreference("KeepInTray", enabled) }

func setBoolPreference(name string, enabled bool) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, preferencesKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	var value uint32
	if enabled {
		value = 1
	}
	return key.SetDWordValue(name, value)
}

func setStartup(enabled bool, profileOverride string) error {
	if !enabled {
		clearStartupApproved()
		key, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer key.Close()
		err = key.DeleteValue(startupValue)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}

	executable, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{syscall.EscapeArg(executable), "--windows-startup"}
	if profileOverride != "" {
		args = append(args, "--config", syscall.EscapeArg(profileOverride))
	}
	command := strings.Join(args, " ")
	if len(utf16.Encode([]rune(command))) >= 260 {
		return errors.New("путь слишком длинный для автозагрузки Windows")
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if err := key.SetStringValue(startupValue, command); err != nil {
		return err
	}
	clearStartupApproved()
	return nil
}
