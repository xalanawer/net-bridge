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
	"regexp"
	"slices"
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
	markerPath := filepath.Join(s.root, pendingUpdateMarker)
	if _, statErr := os.Lstat(markerPath); !errors.Is(statErr, os.ErrNotExist) {
		return errUpdateRollback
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
	oldDigests := make(map[string]string)
	installedDigests := make(map[string]string)
	markerWritten := false
	defer func() {
		if err == nil {
			return
		}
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
			if markerWritten {
				_ = os.Remove(markerPath)
			}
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
		installedDigests[name] = fmt.Sprintf("%x", s.hashes[name])
		c := change{target: target}
		if _, statErr := os.Lstat(target); statErr == nil {
			if regular, e := isRegularNonReparse(target); e != nil || !regular {
				return update.ErrPackage
			}
			digest, e := fileDigestForRollback(target)
			if e != nil {
				return e
			}
			oldDigests[name] = digest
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
	marker.OldDigests = oldDigests
	marker.NewDigests = installedDigests
	rawMarker, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	if err = writeFileAtomicSafe(markerPath, rawMarker, false); err != nil {
		return err
	}
	markerWritten = true
	return s.withVerifiedImage(s.exe, start)
}

const (
	pendingUpdateMarker = ".netbridge-pending-update"
	maxRetainedBackups  = 2
)

var updateBackupName = regexp.MustCompile(`^\.netbridge-backup-[0-9]{1,10}$`)

func fileDigestForRollback(path string) (string, error) {
	if ok, err := isRegularNonReparse(path); err != nil || !ok {
		return "", errUpdateRollback
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, (64<<20)+1))
	if err != nil || n > 64<<20 {
		return "", errUpdateRollback
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

type pendingUpdateState struct {
	OldDigests  map[string]string `json:"oldDigests"`
	NewDigests  map[string]string `json:"newDigests"`
	BackupDir   string            `json:"backupDir"`
	FromVersion string            `json:"fromVersion"`
	ToVersion   string            `json:"toVersion"`
	Files       []string          `json:"files"`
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
	marker := filepath.Join(root, pendingUpdateMarker)
	raw, err := readRegularFileSafe(marker, 64<<10)
	if err != nil {
		return
	}
	var state pendingUpdateState
	if json.Unmarshal(raw, &state) != nil || state.ToVersion != appVersion || !updateBackupName.MatchString(state.BackupDir) {
		return
	}
	backup := filepath.Join(root, state.BackupDir)
	if validateLocalToolsDir(backup) != nil {
		return
	}
	// Mark only a confirmed update for eventual pruning. Never garbage
	// collect unrelated directories or backups from an incomplete rollback.
	if len(state.OldDigests) > 0 {
		if err := writeFileAtomicSafe(filepath.Join(backup, ".confirmed"), raw, false); err != nil {
			return
		}
	}
	if os.Remove(marker) == nil {
		pruneUpdateBackups(root, maxRetainedBackups)
	}
}

func rollbackPendingUpdate() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if windows.GetCurrentProcessToken().IsElevated() || !strings.EqualFold(filepath.Base(exe), "NetBridge.exe") {
		return errUpdateRollback
	}
	return rollbackUpdateAt(filepath.Dir(exe), appVersion)
}

func rollbackUpdateAt(root, version string) error {
	if err := validateLocalToolsDir(root); err != nil {
		return err
	}
	marker := filepath.Join(root, pendingUpdateMarker)
	raw, err := readRegularFileSafe(marker, 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var state pendingUpdateState
	if json.Unmarshal(raw, &state) != nil || state.ToVersion != version || !updateBackupName.MatchString(state.BackupDir) ||
		len(state.Files) == 0 || state.Files[len(state.Files)-1] != "NetBridge.exe" || state.OldDigests["NetBridge.exe"] == "" {
		return errUpdateRollback
	}
	backup := filepath.Join(root, state.BackupDir)
	seen := map[string]bool{}
	for _, name := range state.Files {
		if !slices.Contains(update.Files, name) || seen[name] {
			return errUpdateRollback
		}
		seen[name] = true
		old, target := filepath.Join(backup, name), filepath.Join(root, name)
		if validateLocalToolsDir(filepath.Dir(old)) != nil || validateLocalToolsDir(filepath.Dir(target)) != nil ||
			verifyStagedBinary(target, state.NewDigests[name], false) != nil {
			return errUpdateRollback
		}
		if hash, ok := state.OldDigests[name]; ok && verifyStagedBinary(old, hash, false) != nil {
			return errUpdateRollback
		}
	}
	// Move each failed target aside on the same volume. Do not delete the
	// running image or trust a path assembled from a marker version.
	failed, err := os.MkdirTemp(root, ".netbridge-failed-")
	if err != nil {
		return err
	}
	var done []string
	undo := func(cause error) error {
		errs := []error{errUpdateRollback, cause}
		for i := len(done) - 1; i >= 0; i-- {
			name := done[i]
			target := filepath.Join(root, name)
			if state.OldDigests[name] != "" {
				if e := os.Rename(target, filepath.Join(backup, name)); e != nil {
					errs = append(errs, e)
					continue
				}
			}
			errs = append(errs, os.Rename(filepath.Join(failed, name), target))
		}
		return errors.Join(errs...)
	}
	for _, name := range state.Files {
		target, temp := filepath.Join(root, name), filepath.Join(failed, name)
		if err := os.MkdirAll(filepath.Dir(temp), 0700); err != nil {
			return undo(err)
		}
		if err := os.Rename(target, temp); err != nil {
			return undo(err)
		}
		if state.OldDigests[name] != "" {
			if err := os.Rename(filepath.Join(backup, name), target); err != nil {
				return undo(errors.Join(err, os.Rename(temp, target)))
			}
		}
		done = append(done, name)
	}
	return os.Remove(marker)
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
		if !e.IsDir() || !updateBackupName.MatchString(e.Name()) {
			continue
		}
		p := filepath.Join(root, e.Name())
		if reparse, err := isReparsePoint(p); err != nil || reparse {
			continue
		}
		raw, readErr := readRegularFileSafe(filepath.Join(p, ".confirmed"), 64<<10)
		var receipt pendingUpdateState
		if readErr != nil || json.Unmarshal(raw, &receipt) != nil || receipt.BackupDir != e.Name() || receipt.OldDigests["NetBridge.exe"] == "" {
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
		// Remove only unchanged package files, preserving any other user data.
		raw, err := readRegularFileSafe(filepath.Join(obsolete.path, ".confirmed"), 64<<10)
		var state pendingUpdateState
		if err != nil || json.Unmarshal(raw, &state) != nil || state.BackupDir != filepath.Base(obsolete.path) {
			continue
		}
		for _, name := range update.Files {
			p := filepath.Join(obsolete.path, name)
			if hash := state.OldDigests[name]; hash != "" && validateLocalToolsDir(filepath.Dir(p)) == nil && verifyStagedBinary(p, hash, false) == nil {
				_ = os.Remove(p)
			}
		}
		_ = os.Remove(filepath.Join(obsolete.path, ".confirmed"))
		_ = os.Remove(filepath.Join(obsolete.path, "licenses", "anyui"))
		_ = os.Remove(filepath.Join(obsolete.path, "licenses"))
		_ = os.Remove(obsolete.path)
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
