// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSelfHostAccessStoredWithDPAPI(t *testing.T) {
	dir := t.TempDir()
	const id = "44000feb840b4be248c6a93c6f7a94b4"
	saved := storedAccess{Connection: sampleAccess(t), Invite: "netbridge://v1/test-only"}
	if err := writeStoredAccess(dir, id, saved); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "keys", id+".dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), saved.Connection.Server.Password) || strings.Contains(string(data), saved.Invite) {
		t.Fatal("protected profile contains plaintext credentials")
	}
	actual, err := loadStoredAccess(dir, id)
	if err != nil || !reflect.DeepEqual(actual, saved) {
		t.Fatal("failed to restore the DPAPI access profile")
	}
	saved.Invite = "netbridge://v1/rotated-key"
	if err := writeStoredAccess(dir, id, saved); err != nil {
		t.Fatal(err)
	}
	actual, err = loadStoredAccess(dir, id)
	if err != nil || !reflect.DeepEqual(actual, saved) {
		t.Fatal("failed to replace the guest invitation")
	}
}
