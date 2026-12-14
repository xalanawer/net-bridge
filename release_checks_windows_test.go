// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestTrafficWriteFailureAndLastSample(t *testing.T) {
	dir := t.TempDir()
	a := controller{profile: dir, config: config{AccessID: "test", Profiles: []keyProfileMeta{{ID: "test", BytesRx: 8}}}, trafficUnsavedRx: 10, trafficUnsavedTx: 3}
	now := time.Now()
	if err := a.flushTrafficLocked(now); err == nil || a.status().TotalRx != 18 || a.config.Profiles[0].BytesRx != 8 {
		t.Fatal("failed save counted bytes twice")
	}
	a.profile = filepath.Join(dir, "сеть 世界.json")
	if err := a.flushTrafficLocked(now); err != nil {
		t.Fatal(err)
	}
	a.run = &session{Context: t.Context(), config: a.config}
	a.state = dashboard{Phase: "stopping", ConnectedAt: now.Format(time.RFC3339)}
	a.traffic.reader = func() (trafficSample, bool) { return trafficSample{22, 44}, true }
	a.traffic.baseline(now)
	a.traffic.reader = func() (trafficSample, bool) { return trafficSample{25, 49}, true }
	if err := a.captureTrafficLocked(now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	saved, err := loadConfig(a.profile)
	if err != nil || saved.Profiles[0].BytesRx != 21 || saved.Profiles[0].BytesTx != 8 {
		t.Fatal("incorrect totals after retry and disconnect")
	}
}

func TestStaleProfileAndUnreadableKey(t *testing.T) {
	dir := t.TempDir()
	id := newAccessID()
	access := sampleAccess(t)
	if err := writeStoredAccess(dir, id, storedAccess{Connection: access}); err != nil {
		t.Fatal(err)
	}
	c := configWithAccess(config{SOCKSPort: 1080, HTTPPort: 8080}, access)
	c.AccessID = id
	c.Profiles = []keyProfileMeta{{ID: id, BytesRx: 500, Name: "current"}}
	a := controller{profile: filepath.Join(dir, "client.json"), work: dir, config: c}
	c.Profiles = []keyProfileMeta{{ID: id, Name: "stale"}}
	if err := a.writeProfile(c); err != nil {
		t.Fatal(err)
	}
	if m := a.config.findProfile(id); m.BytesRx != 500 || m.Name != "current" {
		t.Fatal("stale draft overwrote active metadata")
	}
	if err := os.WriteFile(filepath.Join(dir, "keys", id+".dpapi"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if next := a.effectiveConfig(a.config); next.Access != nil || next.validate() == nil {
		t.Fatal("cached credentials used after key corruption")
	}
}

func TestUninstallPreservesUnknownFiles(t *testing.T) {
	root := t.TempDir()
	runtimeDir, state, logs := filepath.Join(root, "runtime"), filepath.Join(root, "state"), filepath.Join(root, "logs")
	for _, dir := range []string{runtimeDir, state, logs} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	known := filepath.Join(runtimeDir, singBoxRuntimeFile)
	snapshot := filepath.Join(state, "legacy-dns.before.json")
	unknown := filepath.Join(root, "saved")
	for _, path := range []string{known, snapshot, unknown} {
		if err := os.WriteFile(path, []byte("preserve"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := removeRuntimeFiles(root, runtimeDir, state, logs); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{snapshot, unknown} {
		if data, err := os.ReadFile(path); err != nil || string(data) != "preserve" {
			t.Fatal("cleanup removed unrelated data")
		}
	}
	if _, err := os.Stat(known); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("runtime binary remains")
	}
}

func TestRecoveryBudgetAndCancellation(t *testing.T) {
	crash := retryableTunExit{errors.New("child exited")}
	for _, tc := range []struct {
		name     string
		failure  error
		phase    string
		attempts int
	}{
		{"crash", crash, "ready", 2}, {"startup", crash, "starting", 1}, {"rollback", errors.Join(crash, errors.New("rollback failed")), "ready", 1}, {"other", errors.New("IPC"), "ready", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &session{Context: t.Context()}
			a := controller{worker: &tunWorker{}, run: s, state: dashboard{Phase: tc.phase}}
			n := 0
			err := a.serveWithRecovery(s, func(*session) error { n++; return tc.failure }, 0)
			if n != tc.attempts || err != tc.failure {
				t.Fatalf("calls=%d, err=%v", n, err)
			}
		})
	}
	for range 100 {
		ctx, cancel := context.WithCancel(t.Context())
		s := &session{Context: ctx, cancel: cancel}
		a := controller{worker: &tunWorker{}, run: s, changed: make(chan struct{}, 1), state: dashboard{Phase: "ready"}}
		done := make(chan error, 1)
		go func() {
			done <- a.serveWithRecovery(s, func(s *session) error {
				if s.recovering {
					return errors.New("retried after stop")
				}
				return crash
			}, time.Minute)
		}()
		select {
		case <-a.changed:
		case <-time.After(time.Second):
			cancel()
			t.Fatal("no retry notification")
		}
		a.stop()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			cancel()
			t.Fatal("retry did not stop")
		}
		cancel()
	}
}

func TestAccessKeyEncodedLimit(t *testing.T) {
	a := sampleAccess(t)
	a.DNSDomains = "#" + strings.Repeat("<", 20000)
	if key, err := encodeAccessKey(a); err == nil || key != "" {
		t.Fatal("exported a key larger than the decoder accepts")
	}
}

func FuzzAccessKey(f *testing.F) {
	f.Add(accessKeyPrefix + "invalid")
	f.Add("netbridge://v2/")
	f.Fuzz(func(t *testing.T, value string) {
		a, err := decodeAccessKey(value)
		if err != nil {
			return
		}
		encoded, err := encodeAccessKey(a)
		if err != nil {
			return
		}
		b, err := decodeAccessKey(encoded)
		if err != nil || !reflect.DeepEqual(a, b) {
			t.Fatal("access key round trip")
		}
	})
}

func FuzzInstallerAddressAndReply(f *testing.F) {
	f.Add("1.1.1.1", 22, `{"ip":"1.1.1.1","kind":"new"}`)
	f.Add("::ffff:127.0.0.1", -1, installerJSONBegin+"{"+installerJSONEnd)
	f.Fuzz(func(t *testing.T, ip string, port int, response string) {
		r := selfHostRequest{IP: ip, SSHPort: port}
		addr, err := r.address()
		if err == nil {
			ep, parseErr := netip.ParseAddrPort(addr)
			if parseErr != nil || !ep.Addr().Is4() || !isPublicUnicastIP(ep.Addr()) || int(ep.Port()) != port || port <= 0 {
				t.Fatal("invalid address")
			}
		}
		data := []byte(response)
		if len(extractFramedJSON(data)) > len(data) {
			t.Fatal("invalid response bounds")
		}
		state, err := readSelfHostInstallation(r, data)
		if err == nil {
			if _, err := publicServerIP(state.IP); err != nil {
				t.Fatal("accepted invalid endpoint")
			}
		}
		_, _ = readSelfHostProfiles(r, data)
	})
}
