// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

func testClientDirectory(work, id string) string {
	return filepath.Join(work, "test-clients", id)
}

func cleanupTestClients(rootWork string) {
	if rootWork == "" {
		return
	}
	_ = safeRemoveSubtree(rootWork, "test-clients")
}

func (a *controller) startCleanClient() error {
	a.mu.Lock()
	if err := a.canChangeProfile(); err != nil {
		a.mu.Unlock()
		return err
	}
	id := newAccessID()
	work := testClientDirectory(a.rootWork, id)
	if err := os.MkdirAll(work, 0700); err != nil {
		a.mu.Unlock()
		return err
	}
	oldWorker, err := a.selectClientProfileLocked(work, filepath.Join(work, "client.json"), id)
	a.mu.Unlock()
	if oldWorker != nil {
		oldWorker.close()
	}
	return err
}

func (a *controller) returnToPrimary() error {
	a.mu.Lock()
	if err := a.canChangeProfile(); err != nil {
		a.mu.Unlock()
		return err
	}
	prevTestID := a.testID
	rootWork := a.rootWork
	oldWorker, err := a.selectClientProfileLocked(a.rootWork, a.primary, "")
	a.mu.Unlock()
	if oldWorker != nil {
		oldWorker.close()
	}
	if err != nil {
		return err
	}
	if prevTestID != "" && rootWork != "" {
		_ = safeRemoveSubtree(rootWork, filepath.Join("test-clients", prevTestID))
	}
	return nil
}

func (a *controller) canChangeProfile() error {
	if a.run != nil || a.taskDone != nil {
		return errors.New("сначала отключите NetBridge и дождитесь завершения операции")
	}
	return nil
}

func (a *controller) selectClientProfileLocked(work, profile, testID string) (*tunWorker, error) {
	c, err := loadConfig(profile)
	if err != nil {
		return nil, err
	}
	if err := a.flushTrafficLocked(time.Now()); err != nil {
		return nil, err
	}
	oldWorker := a.worker
	a.worker = nil
	c.Transport = "global"
	c.DNSEnabled = true
	a.config, a.work, a.profile, a.testID = c, work, profile, testID
	a.preset = loadProxyPreset(work)
	a.state = dashboard{
		Phase:         "idle",
		Setup:         setupStatus{ID: a.state.Setup.ID},
		DisconnectSeq: a.state.DisconnectSeq,
	}
	a.refreshToolsLocked()
	a.notifyLocked()
	return oldWorker, nil
}
