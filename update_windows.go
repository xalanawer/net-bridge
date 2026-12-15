// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/xalanawer/net-bridge/internal/update"
	"golang.org/x/sys/windows"
)

//go:embed update_key.pub
var updatePublicKey string

const updateOrigin = "https://github.com/xalanawer/net-bridge.git"
const updateBranch = "windows-updates"
const updateRawBase = "https://raw.githubusercontent.com/xalanawer/net-bridge/refs/heads/" + updateBranch + "/"

var (
	errUpdateGit      = errors.New("missing Git for Windows")
	errUpdatePull     = errors.New("cannot pull updates")
	errUpdatePrivate  = errors.New("update channel requires authentication")
	errUpdateElevated = errors.New("updates require an unelevated desktop")
	errUpdateOlder    = errors.New("refusing an older version")
	errUpdateCheck    = errors.New("update executable version check failed")
	errUpdateRollback = errors.New("update rollback incomplete")
	errUpdateLocation = errors.New("update requires a local writable NetBridge installation")
)

type verifiedUpdate struct {
	version            string
	archive, signature []byte
}

func updateGitPath() (string, error) {
	for _, base := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramFiles, windows.FOLDERID_UserProgramFiles} {
		root, err := windows.KnownFolderPath(base, 0)
		if err != nil || root == "" {
			continue
		}
		name := filepath.Join(root, "Git", "cmd", "git.exe")
		if ok, err := isRegularNonReparse(name); err == nil && ok && validateLocalToolsDir(filepath.Dir(name)) == nil {
			return name, nil
		}
	}
	return "", errUpdateGit
}

// A fresh, shallow checkout never touches the user's clone. Do not inherit
// URL rewrites, hooks, external filters, credential command overrides or submodules.
func pullUpdate(ctx context.Context, git, dir string) error {
	run := func(args ...string) error {
		opts := []string{"-c", "credential.helper=manager", "-c", "credential.interactive=false", "-c", "core.autocrlf=false", "-c", "core.hooksPath=NUL", "-c", "http.followRedirects=false", "-c", "fetch.fsckObjects=true", "-c", "gc.auto=0"}
		cmd := exec.CommandContext(ctx, git, append(opts, args...)...)
		cmd.Dir = dir
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		system, err := windows.GetSystemDirectory()
		if err != nil {
			return err
		}
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			k = strings.ToUpper(k)
			if strings.HasPrefix(k, "GIT_") || strings.HasPrefix(k, "GCM_") || k == "PATH" || k == "HOME" || k == "SSH_ASKPASS" || k == "SSL_CERT_FILE" || k == "CURL_CA_BUNDLE" {
				continue
			}
			cmd.Env = append(cmd.Env, kv)
		}
		cmd.Env = append(cmd.Env, "PATH="+filepath.Dir(git)+";"+system, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=NUL", "GIT_ALLOW_PROTOCOL=https", "GIT_TERMINAL_PROMPT=0", "GCM_INTERACTIVE=never", "GIT_LFS_SKIP_SMUDGE=1")
		cmd.WaitDelay = 2 * time.Second
		job, err := startManagedProcess(cmd, false)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(job)
		return cmd.Wait()
	}
	if err := run("init", "--quiet", "--template=", "--initial-branch="+updateBranch, "."); err != nil {
		return errUpdatePull
	}
	if err := run("pull", "--quiet", "--ff-only", "--no-rebase", "--no-tags", "--depth=1", "--no-recurse-submodules", updateOrigin, updateBranch); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errUpdatePull
	}
	return nil
}

func newUpdateHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || req.URL.User != nil {
				return errors.New("insecure update redirect")
			}
			return nil
		},
	}
}

func downloadUpdateFile(ctx context.Context, client *http.Client, targetURL string, maxBytes int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "NetBridge/"+appVersion)
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, resp.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, resp.StatusCode, ctx.Err()
		}
		return nil, resp.StatusCode, err
	}
	if int64(len(data)) > maxBytes {
		return nil, resp.StatusCode, update.ErrPackage
	}
	return data, resp.StatusCode, nil
}

// fetchUpdateHTTP checks the signed update branch directly over HTTPS without
// requiring Git for Windows. Authenticate equal versions with a small digest
// or the complete legacy archive. Returns tryGit=true when the repository appears
// private (HTTP 401/403/404) or raw GitHub is unreachable.
func fetchUpdateHTTP(ctx context.Context, client *http.Client, baseURL, current string, pubKey []byte) (*verifiedUpdate, bool, error) {
	return fetchUpdateHTTPKeys(ctx, client, baseURL, current, []ed25519.PublicKey{ed25519.PublicKey(pubKey)})
}

func fetchUpdateHTTPKeys(ctx context.Context, client *http.Client, baseURL, current string, keys []ed25519.PublicKey) (*verifiedUpdate, bool, error) {
	if _, err := update.Compare("0.0.0", current); err != nil {
		return nil, false, err
	}
	sig, status, err := downloadUpdateFile(ctx, client, baseURL+update.SignatureName, update.MaxSignature)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, false, err
		}
		return nil, true, errUpdatePull
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound {
		return nil, true, errUpdatePrivate
	}
	if status != http.StatusOK {
		return nil, true, errUpdatePull
	}
	ver, err := update.SignatureVersion(sig)
	if err != nil {
		return nil, false, err
	}
	cmp, err := update.Compare(ver, current)
	if err != nil {
		return nil, false, err
	}
	if cmp < 0 {
		return nil, false, errUpdateOlder
	}
	if cmp == 0 {
		digest, status, err := downloadUpdateFile(ctx, client, baseURL+update.DigestName, sha256.Size)
		if err != nil {
			return nil, false, err
		}
		if status == http.StatusOK {
			if err := update.VerifyDigestAny(keys, sig, digest); err != nil {
				return nil, false, err
			}
			return nil, false, nil
		}
		if status != http.StatusNotFound {
			return nil, true, errUpdatePull
		}
	}
	data, status, err := downloadUpdateFile(ctx, client, baseURL+update.ArchiveName, update.MaxArchive)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, false, err
		}
		return nil, true, errUpdatePull
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound {
		return nil, true, errUpdatePrivate
	}
	if status != http.StatusOK {
		return nil, true, errUpdatePull
	}
	verified, err := verifyUpdateWithKeys(keys, sig, data, current)
	return verified, false, err
}

func verifyUpdate(sig, data []byte, current string) (*verifiedUpdate, error) {
	keys, err := update.ParsePublicKeys(updatePublicKey)
	if err != nil {
		return nil, update.ErrPackage
	}
	return verifyUpdateWithKeys(keys, sig, data, current)
}

func verifyUpdateWithKey(pub, sig, data []byte, current string) (*verifiedUpdate, error) {
	return verifyUpdateWithKeys([]ed25519.PublicKey{ed25519.PublicKey(pub)}, sig, data, current)
}

func verifyUpdateWithKeys(keys []ed25519.PublicKey, sig, data []byte, current string) (*verifiedUpdate, error) {
	ver, err := update.VerifyAny(keys, sig, data)
	if err != nil {
		return nil, err
	}
	cmp, err := update.Compare(ver, current)
	if err != nil {
		return nil, err
	}
	if cmp < 0 {
		return nil, errUpdateOlder
	}
	if cmp == 0 {
		return nil, nil
	}
	return &verifiedUpdate{ver, data, sig}, nil
}

func fetchUpdateGit(ctx context.Context, git, current string) (*verifiedUpdate, error) {
	if err := validateLocalToolsDir(os.TempDir()); err != nil {
		return nil, errUpdateLocation
	}
	dir, err := os.MkdirTemp("", "netbridge-pull-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err = validateLocalToolsDir(dir); err != nil {
		return nil, err
	}
	if err = pullUpdate(ctx, git, dir); err != nil {
		return nil, err
	}
	sig, err := readRegularFileSafe(filepath.Join(dir, update.SignatureName), update.MaxSignature)
	if err != nil {
		return nil, update.ErrPackage
	}
	data, err := readRegularFileSafe(filepath.Join(dir, update.ArchiveName), update.MaxArchive)
	if err != nil {
		return nil, update.ErrPackage
	}
	return verifyUpdate(sig, data, current)
}

func fetchUpdate(parent context.Context, current string) (*verifiedUpdate, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		return nil, errUpdateElevated
	}
	keys, err := update.ParsePublicKeys(updatePublicKey)
	if err != nil {
		return nil, update.ErrPackage
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	candidate, tryGit, httpErr := fetchUpdateHTTPKeys(ctx, newUpdateHTTPClient(), updateRawBase, current, keys)
	if !tryGit {
		return candidate, httpErr
	}
	git, gitErr := updateGitPath()
	if gitErr != nil {
		if errors.Is(httpErr, errUpdatePrivate) {
			return nil, errUpdateGit
		}
		return nil, httpErr
	}
	return fetchUpdateGit(ctx, git, current)
}

type updateStage struct {
	dir, root, exe, version string
	files                   []string
	hashes                  map[string][32]byte
}

func (s *updateStage) discard() {
	if s != nil {
		_ = os.RemoveAll(s.dir)
	}
}

// Never overwrite an active --config file or a customized example.
func (s *updateStage) protectProfile(profile string) {
	active := normalizePathForCompare(profile)
	keep := make([]string, 0, len(s.files))
	for _, name := range s.files {
		path := filepath.Join(s.root, name)
		if name != "NetBridge.exe" && active != "" && active == normalizePathForCompare(path) {
			continue
		}
		if name == "client.example.json" {
			data, err := readRegularFileSafe(path, maxProfileBytes)
			if !errors.Is(err, os.ErrNotExist) && (err != nil || !bytes.Equal(data, exampleConfig)) {
				continue
			}
		}
		keep = append(keep, name)
	}
	s.files = keep
}

func prepareUpdate(ctx context.Context, candidate *verifiedUpdate, exe, current string) (*updateStage, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		return nil, errUpdateElevated
	}
	if candidate == nil {
		return nil, errUpdateCheck
	}
	if !strings.EqualFold(filepath.Base(exe), "NetBridge.exe") {
		return nil, errUpdateLocation
	}
	verified, err := verifyUpdate(candidate.signature, candidate.archive, current)
	if err != nil {
		return nil, err
	}
	if verified == nil || verified.version != candidate.version {
		return nil, update.ErrVersion
	}
	entries, err := update.Unpack(verified.archive)
	if err != nil {
		return nil, err
	}
	root := filepath.Dir(exe)
	if err = validateLocalToolsDir(root); err != nil {
		return nil, errUpdateLocation
	}
	dir, err := os.MkdirTemp(root, ".netbridge-update-")
	if err != nil {
		return nil, errUpdateLocation
	}
	s := &updateStage{dir: dir, root: root, exe: exe, version: verified.version, files: update.Files, hashes: make(map[string][32]byte)}
	ok := false
	defer func() {
		if !ok {
			s.discard()
		}
	}()
	// An in-place developer build or standalone EXE must not replace adjacent source files.
	_, sourceErr := os.Lstat(filepath.Join(root, "go.mod"))
	_, noticeErr := os.Lstat(filepath.Join(root, "THIRD_PARTY_NOTICES.md"))
	if !errors.Is(sourceErr, os.ErrNotExist) || noticeErr != nil {
		s.files = []string{"NetBridge.exe"}
	}
	for _, name := range s.files {
		file := filepath.Join(dir, name)
		if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			return nil, err
		}
		if err = writeFileAtomicSafe(file, entries[name], false); err != nil {
			return nil, err
		}
		s.hashes[name] = sha256.Sum256(entries[name])
	}
	timeout, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = s.withVerifiedImage(filepath.Join(dir, "NetBridge.exe"), func(path string) error {
		cmd := exec.CommandContext(timeout, path, "--version", "--quiet")
		cmd.Dir = dir
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		output, err := cmd.Output()
		if err != nil || !strings.HasPrefix(string(output), "NetBridge "+verified.version+" (commit ") {
			return errUpdateCheck
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

// Deny writes and deletes through CreateProcess, including the version probe.
func (s *updateStage) withVerifiedImage(path string, launch func(string) error) error {
	if err := validateLocalToolsDir(filepath.Dir(path)); err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err = verifyStagedBinary(path, fmt.Sprintf("%x", s.hashes["NetBridge.exe"]), false); err != nil {
		return errUpdateCheck
	}
	return launch(path)
}

// All paths are on one volume. Keep the old image, even after a successful
// restart. A failed rename or launch rolls back every already modified file.
func (s *updateStage) commit(start func(string) error) (err error) {
	if err = validateLocalToolsDir(s.root); err != nil {
		return err
	}
	backup, err := os.MkdirTemp(s.root, ".netbridge-backup-")
	if err != nil {
		return err
	}
	type change struct {
		target, old string
		replaced    bool
	}
	var changed []change
	defer func() {
		if err == nil {
			return
		}
		_ = os.Remove(filepath.Join(s.root, pendingUpdateMarker))
		var failures []error
		for i := len(changed) - 1; i >= 0; i-- {
			c := changed[i]
			if c.replaced {
				failures = append(failures, os.Remove(c.target))
			}
			if c.old != "" {
				failures = append(failures, os.Rename(c.old, c.target))
			}
		}
		if restore := errors.Join(failures...); restore != nil {
			err = errors.Join(errUpdateRollback, err, restore)
		} else {
			_ = os.RemoveAll(backup)
		}
	}()
	for _, name := range s.files {
		staged, target := filepath.Join(s.dir, name), filepath.Join(s.root, name)
		if err = validateLocalToolsDir(filepath.Dir(staged)); err != nil {
			return err
		}
		if err = verifyStagedBinary(staged, fmt.Sprintf("%x", s.hashes[name]), false); err != nil {
			return err
		}
		parent := filepath.Dir(target)
		if err = validateLocalToolsDir(parent); err != nil {
			return err
		}
		if err = os.MkdirAll(parent, 0700); err != nil {
			return err
		}
		if err = validateLocalToolsDir(parent); err != nil {
			return err
		}
		c := change{target: target}
		if _, statErr := os.Lstat(target); statErr == nil {
			if regular, e := isRegularNonReparse(target); e != nil || !regular {
				return update.ErrPackage
			}
			c.old = filepath.Join(backup, name)
			if err = os.MkdirAll(filepath.Dir(c.old), 0700); err != nil {
				return err
			}
			if err = os.Rename(target, c.old); err != nil {
				return err
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		changed = append(changed, c)
		if err = os.Rename(staged, target); err != nil {
			return err
		}
		changed[len(changed)-1].replaced = true
	}
	marker := pendingUpdateState{
		BackupDir:   filepath.Base(backup),
		FromVersion: appVersion,
		ToVersion:   s.version,
		Files:       s.files,
	}
	if rawMarker, mErr := json.Marshal(marker); mErr == nil {
		_ = writeFileAtomicSafe(filepath.Join(s.root, pendingUpdateMarker), rawMarker, false)
	}
	return s.withVerifiedImage(s.exe, start)
}

const (
	pendingUpdateMarker = ".netbridge-pending-update"
	maxRetainedBackups  = 2
)

type pendingUpdateState struct {
	BackupDir   string   `json:"backupDir"`
	FromVersion string   `json:"fromVersion"`
	ToVersion   string   `json:"toVersion"`
	Files       []string `json:"files"`
}

// confirmRunningUpdate marks a newly updated client healthy after GUI/tray
// initialization succeeds and prunes obsolete .netbridge-backup-* folders.
func confirmRunningUpdate() {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return
	}
	root := filepath.Dir(exe)
	if validateLocalToolsDir(root) != nil {
		return
	}
	_ = os.Remove(filepath.Join(root, pendingUpdateMarker))
	pruneUpdateBackups(root, maxRetainedBackups)
}

// rollbackPendingUpdate restores backed-up files if a newly updated process
// fails before completing GUI initialization.
func rollbackPendingUpdate() error {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return err
	}
	root := filepath.Dir(exe)
	if err := validateLocalToolsDir(root); err != nil {
		return err
	}
	markerPath := filepath.Join(root, pendingUpdateMarker)
	raw, err := readRegularFileSafe(markerPath, 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var state pendingUpdateState
	if err := json.Unmarshal(raw, &state); err != nil || state.BackupDir == "" || !strings.HasPrefix(state.BackupDir, ".netbridge-backup-") || !filepath.IsLocal(state.BackupDir) {
		return errUpdateRollback
	}
	backup := filepath.Join(root, state.BackupDir)
	if reparse, err := isReparsePoint(backup); err != nil || reparse {
		return errUpdateRollback
	}
	var failures []error
	for _, name := range state.Files {
		if !filepath.IsLocal(name) {
			continue
		}
		oldFile := filepath.Join(backup, name)
		target := filepath.Join(root, name)
		if _, statErr := os.Lstat(oldFile); errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if strings.EqualFold(name, "NetBridge.exe") {
			// On Windows the running EXE cannot be deleted directly, but can be
			// renamed out of the way so the previous version takes its place.
			failedPath := filepath.Join(root, ".netbridge-failed-"+state.ToVersion+".exe")
			_ = os.Remove(failedPath)
			if err := os.Rename(target, failedPath); err != nil {
				failures = append(failures, err)
				continue
			}
		} else {
			_ = os.Remove(target)
		}
		if err := os.Rename(oldFile, target); err != nil {
			failures = append(failures, err)
		}
	}
	_ = os.Remove(markerPath)
	return errors.Join(failures...)
}

func pruneUpdateBackups(root string, keep int) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	type item struct {
		path string
		mod  time.Time
	}
	var backups []item
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), ".netbridge-backup-") {
			continue
		}
		p := filepath.Join(root, e.Name())
		if reparse, err := isReparsePoint(p); err != nil || reparse {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		backups = append(backups, item{path: p, mod: info.ModTime()})
	}
	if len(backups) <= keep {
		return
	}
	sort.Slice(backups, func(i, j int) bool { return backups[i].mod.After(backups[j].mod) })
	for _, obsolete := range backups[keep:] {
		_ = os.RemoveAll(obsolete.path)
	}
}

const startupAck = "NB-CONFIG-OK\n"

// Keep the previous process and rollback files alive until the new binary
// can read the real profile. The desktop mutex still belongs to the parent.
func restartUpdatedClient(exe, profile string) error {
	cmd := exec.Command(exe, fmt.Sprintf("--after-update=%d", os.Getpid()), "--update-ack", "--quiet", "--config", profile)
	cmd.Dir = filepath.Dir(exe)
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	cmd.Stdout = w
	err = cmd.Start()
	w.Close()
	if err != nil {
		return err
	}
	ready := make(chan bool, 1)
	go func() {
		b := make([]byte, len(startupAck))
		_, err := io.ReadFull(r, b)
		ready <- err == nil && string(b) == startupAck
	}()
	select {
	case ok := <-ready:
		if ok {
			_ = cmd.Process.Release()
			return nil
		}
	case <-time.After(8 * time.Second):
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	return errors.New("новая версия не подтвердила чтение профиля")
}

func waitForUpdateParent(pid uint32) error {
	proc, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(proc)
	state, err := windows.WaitForSingleObject(proc, 45000)
	if err != nil {
		return err
	}
	if state != windows.WAIT_OBJECT_0 {
		return errors.New("NetBridge did not close in time")
	}
	return nil
}
