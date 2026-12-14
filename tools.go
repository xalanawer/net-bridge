// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const singBoxDigest = "314ef85ceff7a847c8c44d99cbfabfb906b1c00e227655ad38b1dbbb2aa563a3"
const cronetDigest = "605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2"
const wintunDigest = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

type component struct {
	file          string
	fileDigest    string
	url           string
	checksum      string
	entry         string
	sidecar       string
	sidecarDigest string
	license       string
	licenseDest   string
}

var singBox = component{
	file:          "sing-box.exe",
	fileDigest:    singBoxDigest,
	sidecar:       "libcronet.dll",
	sidecarDigest: cronetDigest,
	url:           "https://github.com/SagerNet/sing-box/releases/download/v1.14.7/sing-box-1.14.7-windows-amd64.zip",
	checksum:      "61b1041bf371c8c275fca15987419110a1a4f4fae3221d89b40c6b4b84cb9924",
	license:       "LICENSE",
	licenseDest:   "LICENSE-sing-box.txt",
}

var wintun = component{
	file:        "wintun.dll",
	fileDigest:  wintunDigest,
	entry:       "wintun/bin/amd64/wintun.dll",
	url:         "https://www.wintun.net/builds/wintun-0.14.1.zip",
	checksum:    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
	license:     "wintun/LICENSE.txt",
	licenseDest: "LICENSE-wintun.txt",
}

func installed(directory string, c component) bool {
	if c.sidecar != "" && !installed(directory, component{file: c.sidecar, fileDigest: c.sidecarDigest}) {
		return false
	}
	return c.fileDigest != "" && verifyComponentFile(directory, c.file, c.fileDigest) == nil
}

func checkComponentRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("слишком много перенаправлений при загрузке компонентов")
	}
	if req.URL.Scheme != "https" || req.URL.User != nil {
		return errors.New("небезопасное перенаправление при загрузке компонентов")
	}
	return nil
}

func installComponent(ctx context.Context, directory string, c component) error {
	if installed(directory, c) {
		return nil
	}
	if ok, err := installBundledComponent(directory, c); err == nil && ok {
		return nil
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: checkComponentRedirect}
	res, err := client.Do(req)
	if err != nil {
		// Release-host redirects may include signed query strings.
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			return requestErr.Err
		}
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("сервер загрузки вернул HTTP %d", res.StatusCode)
	}

	// Deny write/delete sharing from creation until the ZIP reader is closed.
	// The bytes parsed below must be the same ones hashed during the download.
	archivePath := filepath.Join(directory, ".download-"+rand.Text()+".zip")
	archiveName, err := windows.UTF16PtrFromString(archivePath)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(archiveName, windows.GENERIC_WRITE, windows.FILE_SHARE_READ,
		nil, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	archive := os.NewFile(uintptr(handle), archivePath)
	defer os.Remove(archivePath)
	defer archive.Close()
	hash := sha256.New()
	const maxSize = 100 << 20
	size, err := io.Copy(io.MultiWriter(archive, hash), io.LimitReader(res.Body, maxSize+1))
	if err != nil {
		return err
	}
	if size > maxSize || fmt.Sprintf("%x", hash.Sum(nil)) != c.checksum {
		return fmt.Errorf("архив %s не прошёл проверку SHA-256", c.file)
	}

	reader, err := zip.OpenReader(archive.Name())
	if err != nil {
		return err
	}
	defer reader.Close()

	stage, err := os.MkdirTemp(directory, ".install-*")
	if err != nil {
		return err
	}
	keepStage := false
	defer func() {
		if !keepStage {
			_ = os.RemoveAll(stage)
		}
	}()
	var names []string
	if c.sidecar != "" {
		if err := extractComponent(reader, stage, c.sidecar, ""); err != nil {
			return err
		}
		if err := verifyComponentFile(stage, c.sidecar, c.sidecarDigest); err != nil {
			return err
		}
		names = append(names, c.sidecar)
	}
	if err := extractComponent(reader, stage, c.file, c.entry); err != nil {
		return err
	}
	if err := verifyComponentFile(stage, c.file, c.fileDigest); err != nil {
		return err
	}
	names = append(names, c.file)
	if c.license != "" && c.licenseDest != "" {
		exact := ""
		if strings.Contains(c.license, "/") {
			exact = c.license
		}
		if err := extractEntry(reader, stage, path.Base(c.license), exact, c.licenseDest, 1<<20); err != nil {
			return err
		}
		names = append(names, c.licenseDest)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Commit only after every entry is verified. Preserve backups on partial
	// rollback (e.g. if another application opens a replacement without sharing).
	type change struct{ dest, backup string }
	var changes []change
	rollback := func(cause error) error {
		var failure error
		for i := len(changes) - 1; i >= 0; i-- {
			ch := changes[i]
			if ch.backup != "" {
				failure = errors.Join(failure, os.Rename(ch.backup, ch.dest))
			} else if err := os.Remove(ch.dest); !errors.Is(err, os.ErrNotExist) {
				failure = errors.Join(failure, err)
			}
		}
		if failure != nil {
			keepStage = true
			return errors.Join(cause, fmt.Errorf("не удалось восстановить компоненты, резервная копия в %s: %w", stage, failure))
		}
		return cause
	}
	for _, name := range names {
		ch := change{dest: filepath.Join(directory, name)}
		if ok, err := isRegularNonReparse(ch.dest); err == nil {
			if !ok {
				return rollback(fmt.Errorf("недопустимый тип файла %s", name))
			}
			ch.backup = filepath.Join(stage, name+".bak")
			if err := os.Rename(ch.dest, ch.backup); err != nil {
				return rollback(err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return rollback(err)
		}
		changes = append(changes, ch)
		if err := os.Rename(filepath.Join(stage, name), ch.dest); err != nil {
			return rollback(err)
		}
	}
	if !installed(directory, c) {
		return rollback(fmt.Errorf("не удалось подтвердить установку %s", c.file))
	}
	return nil
}

func extractComponent(reader *zip.ReadCloser, directory, name, exact string) error {
	return extractEntry(reader, directory, name, exact, name, 100<<20)
}

func extractEntry(reader *zip.ReadCloser, directory, matchName, exact, destName string, maxSize int64) error {
	if !filepath.IsLocal(destName) || filepath.Base(destName) != destName || destName == "." {
		return errors.New("недопустимое имя файла компонента")
	}
	for _, entry := range reader.File {
		if path.Base(entry.Name) != matchName || !entry.Mode().IsRegular() || (exact != "" && entry.Name != exact) {
			continue
		}
		if entry.UncompressedSize64 > uint64(maxSize) {
			return fmt.Errorf("файл %s превышает допустимый размер", destName)
		}
		source, err := entry.Open()
		if err != nil {
			return err
		}
		defer source.Close()
		temp, err := os.CreateTemp(directory, ".component-*.tmp")
		if err != nil {
			return err
		}
		defer os.Remove(temp.Name())
		written, err := io.Copy(temp, io.LimitReader(source, maxSize+1))
		syncErr := temp.Sync()
		closeErr := temp.Close()
		if err != nil {
			return err
		}
		if syncErr != nil {
			return syncErr
		}
		if closeErr != nil {
			return closeErr
		}
		if written > maxSize {
			return fmt.Errorf("файл %s превышает допустимый размер при распаковке", destName)
		}
		return os.Rename(temp.Name(), filepath.Join(directory, destName))
	}
	return fmt.Errorf("файл %s отсутствует в архиве", matchName)
}

func verifyComponentFile(directory, name, expected string) error {
	return verifyStagedBinary(filepath.Join(directory, name), expected, false)
}

func installBundledComponent(directory string, c component) (bool, error) {
	if c.sidecar != "" || c.fileDigest == "" {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	return installBundledComponentFromDir(filepath.Dir(exe), directory, c)
}

func installBundledComponentFromDir(sourceDir, directory string, c component) (bool, error) {
	if c.sidecar != "" || c.fileDigest == "" || sourceDir == "" {
		return false, nil
	}
	const maxBundledSize = 16 << 20
	data, err := readRegularFileSafe(filepath.Join(sourceDir, c.file), maxBundledSize)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != c.fileDigest {
		return false, fmt.Errorf("встроенный файл %s не прошёл проверку SHA-256", c.file)
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return false, err
	}
	if err := writeFileAtomicSafe(filepath.Join(directory, c.file), data, false); err != nil {
		return false, err
	}
	if c.licenseDest != "" {
		if lic, err := readRegularFileSafe(filepath.Join(sourceDir, c.licenseDest), 1<<20); err == nil {
			_ = writeFileAtomicSafe(filepath.Join(directory, c.licenseDest), lic, false)
		}
	}
	if !installed(directory, c) {
		return false, fmt.Errorf("не удалось подтвердить установку %s", c.file)
	}
	return true, nil
}
