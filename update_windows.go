// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

var (
	errUpdateGit      = errors.New("missing Git for Windows")
	errUpdatePull     = errors.New("cannot pull updates")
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

func verifyUpdate(sig, data []byte, current string) (*verifiedUpdate, error) {
	pub, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(updatePublicKey))
	if err != nil {
		return nil, update.ErrPackage
	}
	ver, err := update.Verify(ed25519.PublicKey(pub), sig, data)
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

func fetchUpdate(parent context.Context, current string) (*verifiedUpdate, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		return nil, errUpdateElevated
	}
	git, err := updateGitPath()
	if err != nil {
		return nil, err
	}
	if err = validateLocalToolsDir(os.TempDir()); err != nil {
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
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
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
	return s.withVerifiedImage(s.exe, start)
}

func restartUpdatedClient(exe, profile string) error {
	args := []string{fmt.Sprintf("--after-update=%d", os.Getpid())}
	if profile != "" {
		args = append(args, "--config", profile)
	}
	cmd := exec.Command(exe, args...)
	cmd.Dir = filepath.Dir(exe)
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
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
