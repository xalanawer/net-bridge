// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type storedAccess struct {
	Connection  managedAccess   `json:"connection"`
	Invite      string          `json:"invite,omitempty"`
	Preferences *keyPreferences `json:"preferences,omitempty"`
}

type keyPreferences struct {
	RouteProcesses []string `json:"routeProcesses,omitempty"`
	RouteCIDRs     []string `json:"routeCidrs,omitempty"`
	BackupAccessID string   `json:"backupAccessId,omitempty"`
	UDPEnabled     bool     `json:"udpEnabled"`
	HTTP3Enabled   bool     `json:"http3Enabled"`
}

var accessIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

const (
	maxProtectedProfileSize = 256 << 10
	dpapiAccessKeyEntropy   = "NetBridge.Key.v1"
)

func loadStoredAccess(directory, id string) (storedAccess, error) {
	var access storedAccess
	if !accessIDPattern.MatchString(id) {
		return access, errors.New("неверный идентификатор ключа NetBridge")
	}
	plain, err := readProtectedProfileWithEntropy(filepath.Join(directory, "keys", id+".dpapi"), dpapiAccessKeyEntropy)
	defer clear(plain)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return access, errors.New("переимпортируйте защищённый ключ NetBridge")
		}
		return access, fmt.Errorf("не удалось расшифровать ключ NetBridge (%w) — переимпортируйте ключ", err)
	}
	if err := json.Unmarshal(plain, &access); err != nil {
		return access, errors.New("переимпортируйте защищённый ключ NetBridge")
	}
	return access, access.Connection.validate()
}

func writeStoredAccess(directory, id string, access storedAccess) error {
	if !accessIDPattern.MatchString(id) {
		return errors.New("неверный идентификатор ключа NetBridge")
	}
	plain, err := json.Marshal(access)
	if err != nil {
		return err
	}
	defer clear(plain)
	if base64.StdEncoding.EncodedLen(len(plain)) > maxProtectedProfileSize {
		return errors.New("слишком большой профиль ключа NetBridge")
	}
	input := windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	entropyBytes := []byte(dpapiAccessKeyEntropy)
	entropyBlob := windows.DataBlob{Size: uint32(len(entropyBytes)), Data: &entropyBytes[0]}
	var output windows.DataBlob
	if err := windows.CryptProtectData(&input, nil, &entropyBlob, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output); err != nil {
		return err
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(output.Data))))
	if base64.StdEncoding.EncodedLen(int(output.Size)) > maxProtectedProfileSize {
		return errors.New("слишком большой зашифрованный профиль ключа NetBridge")
	}
	data := []byte(base64.StdEncoding.EncodeToString(unsafe.Slice(output.Data, output.Size)))
	path := filepath.Join(directory, "keys")
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(path, ".key-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	if err := errors.Join(writeErr, syncErr, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(path, id+".dpapi"))
}

func loadProxyPreset(directory string) string {
	plain, err := readProtectedProfileErr(filepath.Join(directory, "proxy.dpapi"))
	if err != nil {
		return ""
	}
	defer clear(plain)
	value := string(plain)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User == nil {
		return ""
	}
	return value
}

const defaultHysteriaPreset = "hysteria.dpapi"
const discordHysteriaPreset = "discord-hysteria.dpapi"

func (c *config) loadHysteriaProfiles(directory string) {
	c.UDP = loadHysteriaPreset(directory, defaultHysteriaPreset)
	c.DiscordUDP = loadHysteriaPreset(directory, discordHysteriaPreset)
}

func loadHysteriaPreset(directory, filename string) *hysteriaProfile {
	plain, err := readProtectedProfileErr(filepath.Join(directory, filename))
	if err != nil {
		return nil
	}
	defer clear(plain)
	var profile hysteriaProfile
	if err := json.Unmarshal(plain, &profile); err != nil {
		return nil
	}
	return &profile
}

func readProtectedProfileErr(path string) ([]byte, error) {
	return readProtectedProfileWithEntropy(path, "")
}

func readProtectedProfileWithEntropy(path, entropy string) ([]byte, error) {
	data, err := readRegularFileSafe(path, maxProtectedProfileSize)
	if err != nil {
		return nil, err
	}
	encrypted, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(encrypted) == 0 {
		return nil, errors.New("повреждён формат DPAPI")
	}
	input := windows.DataBlob{Size: uint32(len(encrypted)), Data: &encrypted[0]}
	var output windows.DataBlob
	if entropy != "" {
		entropyBytes := []byte(entropy)
		entropyBlob := windows.DataBlob{Size: uint32(len(entropyBytes)), Data: &entropyBytes[0]}
		err = windows.CryptUnprotectData(&input, nil, &entropyBlob, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output)
		if err != nil {
			// Fall back to legacy profiles protected without optional entropy.
			err = windows.CryptUnprotectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output)
		}
	} else {
		err = windows.CryptUnprotectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(output.Data))))
	plain := unsafe.Slice(output.Data, output.Size)
	defer clear(plain)
	return append([]byte(nil), plain...), nil
}
