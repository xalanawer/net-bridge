// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestProtectUpdateProfile(t *testing.T) {
	dir := t.TempDir()
	s := updateStage{root: dir, files: []string{"client.example.json", "LICENSE", "NetBridge.exe"}}
	if err := os.WriteFile(filepath.Join(dir, "client.example.json"), []byte("custom"), 0600); err != nil {
		t.Fatal(err)
	}
	s.protectProfile(filepath.Join(dir, "license"))
	if !slices.Equal(s.files, []string{"NetBridge.exe"}) {
		t.Fatal("an edited example or active profile would be overwritten")
	}
}

func TestUpdateImageLockedDuringLaunch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "NetBridge.exe")
	content := []byte("original")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	s := updateStage{hashes: map[string][32]byte{"NetBridge.exe": sha256.Sum256(content)}}
	err := s.withVerifiedImage(path, func(path string) error {
		if os.WriteFile(path, []byte("changed"), 0600) == nil || os.Remove(path) == nil {
			t.Fatal("verified image was writable or removable during launch")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestUpdateTransaction(t *testing.T) {
	for _, mode := range []string{"success", "launch error", "file changed", "target directory"} {
		t.Run(mode, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "Сборка 世界")
			dir := filepath.Join(root, "staged")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			s := updateStage{dir: dir, root: root, exe: filepath.Join(root, "NetBridge.exe"), files: []string{"LICENSE", "NetBridge.exe"}, hashes: make(map[string][32]byte)}
			for _, name := range s.files {
				if err := os.WriteFile(filepath.Join(root, name), []byte("old"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, name), []byte("new"), 0600); err != nil {
					t.Fatal(err)
				}
				s.hashes[name] = sha256.Sum256([]byte("new"))
			}
			profile := filepath.Join(root, "client.local.json")
			if err := os.WriteFile(profile, []byte("untouched"), 0600); err != nil {
				t.Fatal(err)
			}
			if mode == "file changed" {
				if err := os.WriteFile(filepath.Join(dir, "NetBridge.exe"), []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "target directory" {
				if err := os.Remove(s.exe); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(s.exe, 0700); err != nil {
					t.Fatal(err)
				}
			}
			called := false
			err := s.commit(func(path string) error {
				called = true
				if path != s.exe {
					t.Fatal("unexpected target")
				}
				if mode == "launch error" {
					return errors.New("start failed")
				}
				return nil
			})
			if (err == nil) != (mode == "success") || called != (mode == "success" || mode == "launch error") {
				t.Fatalf("launch %t / %v", called, err)
			}
			for _, name := range s.files {
				if mode == "target directory" && name == "NetBridge.exe" {
					continue
				}
				expected := "old"
				if mode == "success" {
					expected = "new"
				}
				data, err := os.ReadFile(filepath.Join(root, name))
				if err != nil || string(data) != expected {
					t.Fatalf("%s not restored, %v", name, err)
				}
			}
			if data, err := os.ReadFile(profile); err != nil || string(data) != "untouched" {
				t.Fatal("modified user data")
			}
			if mode == "success" {
				backup, err := filepath.Glob(filepath.Join(root, ".netbridge-backup-*", "NetBridge.exe"))
				if err != nil || len(backup) != 1 {
					t.Fatal("backup missing")
				}
				if data, err := os.ReadFile(backup[0]); err != nil || string(data) != "old" {
					t.Fatal("backup invalid")
				}
			}
		})
	}
}

// Explicit opt-in. The test only installs into a freshly created temporary directory.
func TestSignedUpdateFromGitHub(t *testing.T) {
	if os.Getenv("NETBRIDGE_LIVE_UPDATE") != "1" {
		t.Skip("requires explicit access to the private update branch")
	}
	current := os.Getenv("NETBRIDGE_EXPECT_VERSION")
	if current == "" {
		t.Fatal("set NETBRIDGE_EXPECT_VERSION")
	}
	candidate, err := fetchUpdate(t.Context(), "0.0.0")
	if err != nil || candidate == nil || candidate.version != current {
		t.Fatalf("signed update %s not found: %v", current, err)
	}
	if v, err := verifyUpdate(candidate.signature, candidate.archive, current); v != nil || err != nil {
		t.Fatal("same version treated as upgrade")
	}
	if _, err := verifyUpdate(candidate.signature, candidate.archive, "65535.0.0"); !errors.Is(err, errUpdateOlder) {
		t.Fatal("rollback accepted")
	}
	dir := filepath.Join(t.TempDir(), "обновление 试")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"NetBridge.exe", "THIRD_PARTY_NOTICES.md"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(dir, "NetBridge.exe")
	stage, err := prepareUpdate(t.Context(), candidate, target, "0.0.0")
	if err != nil {
		t.Fatal(err)
	}
	defer stage.discard()
	if err := stage.commit(func(exe string) error {
		if !strings.EqualFold(exe, target) {
			t.Fatal("different exe")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := verifyStagedBinary(target, fmt.Sprintf("%x", stage.hashes["NetBridge.exe"]), false); err != nil {
		t.Fatal(err)
	}
	t.Log("verified git pull, signature, embedded version, update, backup and downgrade rejection")
}
