// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCleanClientUsesItsOwnProfileAndKeys(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "primary.json")
	access := storedAccess{Connection: sampleAccess(t), Invite: "netbridge://v1/test-only"}
	a := newController(config{HTTPPort: 8080, SOCKSPort: 1080}, path, root)
	defer a.close()
	if err := a.storeAccess(a.config, access); err != nil {
		t.Fatal(err)
	}
	primary := a.config.AccessID
	if err := a.startCleanClient(); err != nil {
		t.Fatal(err)
	}
	view, err := a.viewProfile()
	if err != nil || !view.TestClient || !view.NeedsSetup || view.CanShare || view.Profile.AccessID != "" {
		t.Fatal("clean profile inherited the working key")
	}
	if a.tools != filepath.Join(root, "tools") || a.work == root {
		t.Fatal("clean profile must isolate credentials and reuse the tools")
	}
	if err := a.storeAccess(a.config, access); err != nil {
		t.Fatal(err)
	}
	testKey := filepath.Join(a.work, "keys", a.config.AccessID+".dpapi")
	id, err := a.forgetConnection()
	if err != nil {
		t.Fatal(err)
	}
	awaitSetupResult(t, a, id)
	if _, err := os.Stat(testKey); !os.IsNotExist(err) {
		t.Fatal("deleted test credentials are still present")
	}
	if err := a.returnToPrimary(); err != nil {
		t.Fatal(err)
	}
	view, err = a.viewProfile()
	if err != nil || view.TestClient || view.NeedsSetup || !view.CanShare || view.Profile.AccessID != primary {
		t.Fatal("returning from the clean test changed the working profile")
	}
}

func awaitSetupResult(t *testing.T, a *controller, id uint64) setupStatus {
	t.Helper()
	a.mu.Lock()
	done := a.taskDone
	a.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the setup operation did not finish")
		}
	}
	state := a.status()
	if state.Task == "setup" || state.Setup.ID != id || state.Setup.Error != "" {
		t.Fatalf("unexpected setup result: %+v", state.Setup)
	}
	return state.Setup
}

func TestForgetLegacyProfileKeepsProtectedProxyOutOfJSON(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "client.local.json")
	profile := config{Transport: "global", DNSDomains: "selected.example.net", DoH: "https://dns.example.com/dns-query", DoHIP: "1.1.1.1"}
	if err := saveConfig(path, profile); err != nil {
		t.Fatal(err)
	}
	effective := profile
	effective.HTTPSProxy = "https://local:protected@proxy.example.net"
	a := newController(effective, path, work)
	defer a.close()
	id, err := a.forgetConnection()
	if err != nil {
		t.Fatal(err)
	}
	awaitSetupResult(t, a, id)
	view, err := a.viewProfile()
	if err != nil || !view.NeedsSetup || view.Profile.HTTPSProxy != "" ||
		view.Profile.DNSDomains != profile.DNSDomains || view.Profile.DoH != profile.DoH {
		t.Fatalf("local reset saved credentials or lost the legacy settings: %v", err)
	}
}

func TestReattachPreviouslyConfiguredLegacyServer(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "client.local.json")
	profile := config{Transport: "global", SetupRequired: true, HTTPPort: 8080, SOCKSPort: 1080,
		DoH: "https://dns.example.com/dns-query", DoHIP: "24.48.64.5", HTTPSProxy: "https://local:fixture@proxy.example.net"}
	if err := saveConfig(path, profile); err != nil {
		t.Fatal(err)
	}
	a := newController(profile, path, work)
	defer a.close()
	id, err := a.connectSelfHost(selfHostRequest{}, selfHostInstallation{Kind: "legacy", IP: profile.DoHIP}, "attach", false)
	if err != nil {
		t.Fatal(err)
	}
	awaitSetupResult(t, a, id)
	view, err := a.viewProfile()
	if err != nil || view.NeedsSetup || view.CanShare || view.Profile.HTTPSProxy != profile.HTTPSProxy {
		t.Fatalf("reconnecting the saved legacy server failed: %v", err)
	}
}

func TestPrepareSharingKeepsLegacyConnectionAndUsesCurrentRoutes(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "client.json")
	guest := sampleAccess(t)
	profile := config{Transport: "global", HTTPPort: 8080, SOCKSPort: 1080,
		DoH: "https://dns.example.com/dns-query", DoHIP: guest.Server.Server, HTTPSProxy: "https://local:fixture@proxy.example.net",
		DNSDomains: "selected.example.net", ProxyDomains: "# private notes\nproxied.example.net"}
	if err := saveConfig(path, profile); err != nil {
		t.Fatal(err)
	}
	a := newController(profile, path, work)
	defer a.close()
	ctx, cancel := context.WithCancel(a.ctx)
	active := &session{Context: ctx, cancel: cancel, done: make(chan struct{})}
	a.mu.Lock()
	a.run, a.state.Phase = active, "ready"
	a.mu.Unlock()
	go func() {
		<-ctx.Done()
		close(active.done)
	}()
	before, err := a.viewProfile()
	if err != nil || before.CanShare || !before.CanPrepareShare {
		t.Fatalf("legacy share setup was not offered: %v", err)
	}
	id, err := a.runProfileSetup("prepare share", setupKeepSession, func(context.Context, config, string, string) (setupStatus, *storedAccess, error) {
		return setupStatus{shareOnly: true}, &storedAccess{Connection: guest}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	awaitSetupResult(t, a, id)
	state := a.status()
	after, err := a.viewProfile()
	if err != nil || state.Phase != "ready" || !state.CanStop || !after.CanShare || after.CanPrepareShare || !reflect.DeepEqual(after.Profile, before.Profile) {
		t.Fatalf("sharing changed the current connection: %v", err)
	}
	key, err := a.shareAccessKey()
	if err != nil {
		t.Fatal(err)
	}
	exported, err := decodeAccessKey(key)
	if err != nil || exported.Server != guest.Server || exported.DNSDomains != profile.DNSDomains ||
		exported.ProxyDomains != invitationDomains(selfHostedProxyDomains(profile)) || strings.Contains(exported.ProxyDomains, "#") {
		t.Fatal("the generated guest key did not include the current routes")
	}
}
