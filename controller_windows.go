// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	msgKindNone    = ""
	msgKindInfo    = "info"
	msgKindSuccess = "success"
	msgKindWarning = "warning"
	msgKindError   = "error"
)

type dashboard struct {
	Phase         string      `json:"phase"`
	Message       string      `json:"message"`
	MessageKind   string      `json:"messageKind,omitempty"`
	Task          string      `json:"task"`
	Issue         bool        `json:"issue"`
	TUN           bool        `json:"tun"`
	CanStop       bool        `json:"canStop"`
	HTTPProxy     string      `json:"httpProxy"`
	SOCKSProxy    string      `json:"socksProxy"`
	ConnectedAt   string      `json:"connectedAt,omitempty"`
	SessionRx     uint64      `json:"sessionRx,omitempty"`
	SessionTx     uint64      `json:"sessionTx,omitempty"`
	RateRx        uint64      `json:"rateRx,omitempty"`
	RateTx        uint64      `json:"rateTx,omitempty"`
	TotalRx       uint64      `json:"totalRx,omitempty"`
	TotalTx       uint64      `json:"totalTx,omitempty"`
	Setup         setupStatus `json:"setup"`
	DisconnectSeq uint64      `json:"-"`
	NoticeSeq     uint64      `json:"-"`
}

type controller struct {
	mu               sync.Mutex
	config           config
	profile          string
	primary          string
	preset           string
	work             string
	rootWork         string
	testID           string
	tools            string
	toolsTUN         bool
	run              *session
	taskDone         chan struct{}
	reconnect        bool
	state            dashboard
	changed          chan struct{}
	ctx              context.Context
	cancel           context.CancelFunc
	worker           *tunWorker
	traffic          trafficTracker
	trafficUnsavedRx uint64
	trafficUnsavedTx uint64
	lastTrafficSave  time.Time
}

type session struct {
	context.Context
	cancel     context.CancelFunc
	done       chan struct{}
	config     config
	err        error
	recovering bool
}

func newController(c config, profile, work string) *controller {
	c.Transport = "global"
	c.DNSEnabled = true
	ctx, cancel := context.WithCancel(context.Background())
	a := &controller{
		config: c, profile: profile, primary: profile, preset: loadProxyPreset(work),
		work: work, rootWork: work, tools: filepath.Join(work, "tools"),
		changed: make(chan struct{}, 1),
		ctx:     ctx, cancel: cancel, state: dashboard{Phase: "idle"},
	}
	a.refreshToolsLocked()
	return a
}

func (a *controller) notifyLocked() {
	if a.changed == nil {
		return
	}
	select {
	case a.changed <- struct{}{}:
	default:
	}
}

func (a *controller) changes() <-chan struct{} {
	return a.changed
}

func (a *controller) refreshToolsLocked() {
	a.toolsTUN = installed(a.tools, singBox) && installed(a.tools, wintun)
}

func (a *controller) status() dashboard {
	a.mu.Lock()
	defer a.mu.Unlock()
	state := a.state
	state.TUN = a.toolsTUN
	state.CanStop = a.reconnect || (a.run != nil && a.run.Err() == nil)
	if state.Phase == "ready" && a.run != nil {
		state.HTTPProxy = loopback(a.run.config.HTTPPort)
		state.SOCKSProxy = loopback(a.run.config.SOCKSPort)
	}
	if meta := a.config.findProfile(a.config.AccessID); meta != nil {
		state.TotalRx = meta.BytesRx + a.trafficUnsavedRx
		state.TotalTx = meta.BytesTx + a.trafficUnsavedTx
	} else {
		state.TotalRx = a.state.SessionRx
		state.TotalTx = a.state.SessionTx
	}
	return state
}

func (a *controller) beginSessionTrafficLocked(now time.Time) {
	a.traffic.baseline(now)
	a.lastTrafficSave = now
	ts := now.UTC().Format(time.RFC3339)
	a.state.ConnectedAt = ts
	a.state.SessionRx = 0
	a.state.SessionTx = 0
	a.state.RateRx = 0
	a.state.RateTx = 0
	if a.config.AccessID != "" {
		a.ensureActiveProfileMetaLocked()
		if meta := a.config.findProfile(a.config.AccessID); meta != nil {
			meta.LastConnectedAt = ts
			_ = saveConfig(a.profile, a.config)
		}
	}
}

func (a *controller) pollSessionTrafficLocked(now time.Time) bool {
	if a.run == nil || (a.state.Phase != "ready" && a.state.Phase != "stopping") || a.state.ConnectedAt == "" ||
		(a.run.config.AccessID != "" && a.run.config.AccessID != a.config.AccessID) {
		return false
	}
	cur, found := a.traffic.sample()
	return a.applyTrafficSampleLocked(now, cur, found)
}

func (a *controller) applyTrafficSampleLocked(now time.Time, cur trafficSample, found bool) bool {
	if a.run == nil || (a.state.Phase != "ready" && a.state.Phase != "stopping") || a.state.ConnectedAt == "" ||
		(a.run.config.AccessID != "" && a.run.config.AccessID != a.config.AccessID) {
		return false
	}
	dRx, dTx, sRx, sTx, rRx, rTx, ok := a.traffic.applySample(now, cur, found)
	if !ok {
		return false
	}
	changed := a.state.SessionRx != sRx || a.state.SessionTx != sTx || a.state.RateRx != rRx || a.state.RateTx != rTx
	a.state.SessionRx = sRx
	a.state.SessionTx = sTx
	a.state.RateRx = rRx
	a.state.RateTx = rTx
	a.trafficUnsavedRx += dRx
	a.trafficUnsavedTx += dTx
	if (a.trafficUnsavedRx > 0 || a.trafficUnsavedTx > 0) && now.Sub(a.lastTrafficSave) >= 60*time.Second {
		_ = a.flushTrafficLocked(now)
	}
	return changed
}

// Include the last partial second before the adapter or active key changes.
func (a *controller) captureTrafficLocked(now time.Time) error {
	a.pollSessionTrafficLocked(now)
	return a.flushTrafficLocked(now)
}

func (a *controller) flushTrafficLocked(now time.Time) error {
	if a.trafficUnsavedRx == 0 && a.trafficUnsavedTx == 0 {
		return nil
	}
	a.lastTrafficSave = now
	if a.config.AccessID != "" {
		a.ensureActiveProfileMetaLocked()
		meta := a.config.findProfile(a.config.AccessID)
		if meta == nil {
			return errors.New("не удалось найти активный профиль для сохранения статистики")
		}
		next := a.config
		next.Profiles = append([]keyProfileMeta(nil), next.Profiles...)
		updated := next.findProfile(next.AccessID)
		updated.BytesRx += a.trafficUnsavedRx
		updated.BytesTx += a.trafficUnsavedTx
		if err := saveConfig(a.profile, next); err != nil {
			return err
		}
		*meta = *updated
	}
	a.trafficUnsavedRx = 0
	a.trafficUnsavedTx = 0
	return nil
}

func (a *controller) ensureActiveProfileMetaLocked() {
	if a.config.AccessID == "" || a.config.findProfile(a.config.AccessID) != nil {
		return
	}
	saved, err := loadStoredAccess(a.work, a.config.AccessID)
	if err != nil {
		return
	}
	srv := saved.Connection.Server
	fallback := net.JoinHostPort(srv.Server, fmt.Sprintf("%d", srv.Port))
	a.config.upsertProfile(keyProfileMeta{
		ID:      a.config.AccessID,
		Name:    fallback,
		Server:  srv.Server,
		Port:    srv.Port,
		AddedAt: time.Now().UTC().Format(time.RFC3339),
	})
}

func (a *controller) save(c config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ctx.Err(); err != nil {
		return err
	}
	if a.taskDone != nil || (a.run != nil && a.state.Phase != "ready") {
		return errors.New("дождитесь завершения текущей операции")
	}
	if err := a.writeProfile(c); err != nil {
		return err
	}
	service := a.run
	managed := a.config.AccessID != ""
	profilePath := a.profile
	if managed && service == nil {
		a.state.Message = "Профиль сохранён."
		a.state.MessageKind = msgKindSuccess
		a.state.Issue = false
		a.state.NoticeSeq++
		a.notifyLocked()
		return nil
	}
	done := make(chan struct{})
	a.taskDone = done
	a.state.Task = "publish"
	a.state.Issue = false
	a.state.MessageKind = msgKindInfo
	a.state.Message = "Публикуем домены через SSH…"
	if managed {
		a.state.Task = "apply"
		a.state.Message = "Применяем профиль…"
	}
	a.notifyLocked()
	go func() {
		defer close(done)
		var err error
		saved := "Профиль сохранён."
		if !managed {
			err = publishDomains(a.ctx, profilePath)
			saved = "Профиль сохранён, домены опубликованы."
		}
		a.mu.Lock()
		if err == nil && a.ctx.Err() == nil && service != nil && a.run == service && service.Err() == nil {
			a.reconnect = true
			a.state.Phase = "stopping"
			a.state.MessageKind = msgKindInfo
			a.state.Message = saved + " Переподключаем NetBridge…"
			a.notifyLocked()
			service.cancel()
			a.mu.Unlock()
			<-service.done
			a.mu.Lock()
			if service.err != nil {
				a.state.Issue = true
				a.state.MessageKind = msgKindError
				a.state.Message = saved + " " + service.err.Error()
			} else if a.reconnect && a.ctx.Err() == nil {
				if launchErr := a.launchLocked(); launchErr != nil {
					a.state.Phase = "error"
					a.state.Issue = true
					a.state.MessageKind = msgKindError
					a.state.Message = launchErr.Error()
				}
			} else if a.state.Phase == "stopping" {
				a.state.Phase = "idle"
				a.state.MessageKind = msgKindInfo
				a.state.Message = saved
			}
		} else if err != nil {
			a.state.Issue = true
			a.state.MessageKind = msgKindError
			a.state.Message = "Профиль сохранён локально. " + err.Error()
		} else if a.state.Phase != "error" {
			a.state.MessageKind = msgKindSuccess
			a.state.Message = saved
			a.state.NoticeSeq++
		}
		a.reconnect = false
		a.taskDone = nil
		a.state.Task = ""
		a.notifyLocked()
		a.mu.Unlock()
	}()
	return nil
}

func (a *controller) writeProfile(c config) error {
	c.Transport = "global"
	c.DNSEnabled = true
	if len(a.config.Profiles) > 0 {
		c.Profiles = append([]keyProfileMeta(nil), a.config.Profiles...)
	}
	effective := a.effectiveConfig(c)
	if err := effective.validate(); err != nil {
		return err
	}
	if err := saveConfig(a.profile, c); err != nil {
		return fmt.Errorf("не удалось сохранить профиль: %w", err)
	}
	a.config = effective
	return nil
}

func (a *controller) effectiveConfig(c config) config {
	c.Transport = "global"
	c.DNSEnabled = true
	if c.AccessID != "" {
		c.Access = nil
		if saved, err := loadStoredAccess(a.work, c.AccessID); err == nil {
			c.Access = &saved.Connection
		}
		return c
	}
	if c.HTTPSProxy == "" {
		c.HTTPSProxy = a.preset
	}
	if c.UDPEnabled {
		c.loadHysteriaProfiles(a.work)
	}
	return c
}

func (a *controller) downloadLocked(c config, connect bool) {
	done := make(chan struct{})
	toolsDir := a.tools
	a.taskDone = done
	a.state.Task = "download"
	a.state.Phase = "idle"
	a.state.Issue = false
	a.state.MessageKind = msgKindInfo
	a.state.Message = "Загружаем компоненты и проверяем SHA-256…"
	a.notifyLocked()
	go func() {
		defer close(done)
		var failure error
		for _, required := range requiredComponents(c) {
			if err := installComponent(a.ctx, toolsDir, required); err != nil {
				failure = fmt.Errorf("%s: %w", required.file, err)
				break
			}
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.refreshToolsLocked()
		a.taskDone = nil
		a.state.Task = ""
		a.state.MessageKind = msgKindSuccess
		a.state.Message = "Компоненты готовы к запуску"
		if failure == nil && connect && a.ctx.Err() == nil {
			failure = a.launchLocked()
		}
		if failure != nil {
			a.state.Phase = "error"
			a.state.MessageKind = msgKindError
			a.state.Message = failure.Error()
		}
		a.notifyLocked()
	}()
}

func requiredComponents(_ config) []component {
	return []component{singBox, wintun}
}

func (a *controller) startSaved() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ctx.Err(); err != nil {
		return err
	}
	if a.run != nil || a.taskDone != nil {
		return errors.New("дождитесь завершения текущей операции")
	}
	c := a.effectiveConfig(a.config)
	if err := c.validate(); err != nil {
		return err
	}
	a.config = c
	if a.missingComponent(c) != "" {
		a.downloadLocked(c, true)
		return nil
	}
	return a.launchLocked()
}

func (a *controller) missingComponent(c config) string {
	for _, required := range requiredComponents(c) {
		if !installed(a.tools, required) {
			return required.file
		}
	}
	return ""
}

func (a *controller) launchLocked() error {
	if err := a.ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.run = &session{Context: ctx, cancel: cancel, done: make(chan struct{}), config: a.config}
	a.state.Phase = "starting"
	a.state.Issue = false
	a.state.MessageKind = msgKindInfo
	a.state.Message = "Запускаем локальные службы…"
	a.notifyLocked()
	go a.runServices(a.run, a.config)
	return nil
}

func (a *controller) reportStartError(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.run == nil && a.taskDone == nil {
		a.state.Phase = "error"
		a.state.MessageKind = msgKindError
		a.state.Message = err.Error()
		a.notifyLocked()
	}
}

func (a *controller) stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	reconnecting := a.reconnect
	a.reconnect = false
	if a.run != nil {
		a.state.Phase = "stopping"
		a.state.MessageKind = msgKindInfo
		a.state.Message = "Останавливаем службы…"
		a.run.cancel()
		a.notifyLocked()
	} else if reconnecting {
		a.state.Phase = "idle"
		a.state.Message, a.state.MessageKind = disconnectedStatus()
		a.notifyLocked()
	}
}

func (a *controller) close() {
	a.cancel()
	a.mu.Lock()
	service, task := a.run, a.taskDone
	a.mu.Unlock()
	if service != nil {
		<-service.done
	}
	if task != nil {
		<-task
	}
	a.mu.Lock()
	worker := a.worker
	a.worker = nil
	rootWork := a.rootWork
	a.mu.Unlock()
	if worker != nil {
		worker.close()
	}
	cleanupTestClients(rootWork)
}

func (a *controller) check() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ctx.Err(); err != nil {
		return err
	}
	if a.run == nil || a.state.Phase != "ready" || a.taskDone != nil {
		return errors.New("подключение должно быть запущено")
	}
	service, c, done := a.run, a.run.config, make(chan struct{})
	a.taskDone = done
	a.state.Task = "check"
	a.state.Issue = false
	a.state.MessageKind = msgKindInfo
	a.state.Message = "Проверяем подключение…"
	a.notifyLocked()
	go func() {
		defer close(done)
		message := checkGlobal(service.Context, c)
		kind := msgKindSuccess
		if strings.Contains(message, "Ошибка") {
			kind = msgKindError
		} else if !strings.Contains(message, "работают") {
			kind = msgKindWarning
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.taskDone = nil
		a.state.Task = ""
		if a.run == service && a.state.Phase == "ready" {
			a.state.Message = message
			a.state.MessageKind = kind
			a.state.NoticeSeq++
		}
		a.notifyLocked()
	}()
	return nil
}

func (a *controller) runServices(s *session, c config) {
	defer close(s.done)
	err := a.serveWithRecovery(s, a.serveGlobal, 2*time.Second)
	cancelled := s.Err() != nil
	s.cancel()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.finishSessionLocked(s, c, err, cancelled)
}

// Retry a single confirmed child crash per session. A failed cleanup, a
// missing worker, a cancelled start or a pending profile change must win.
func (a *controller) serveWithRecovery(s *session, serve func(*session) error, delay time.Duration) error {
	err := serve(s)
	if _, ok := err.(retryableTunExit); !ok {
		return err
	}
	a.mu.Lock()
	if a.run != s || s.Err() != nil || a.worker == nil || a.state.Phase != "ready" || a.taskDone != nil || a.reconnect {
		a.mu.Unlock()
		return err
	}
	if saveErr := a.captureTrafficLocked(time.Now()); saveErr != nil {
		a.mu.Unlock()
		return errors.Join(err, saveErr)
	}
	s.recovering = true
	a.traffic.reset()
	a.state.ConnectedAt = ""
	a.state.SessionRx, a.state.SessionTx, a.state.RateRx, a.state.RateTx = 0, 0, 0, 0
	a.state.Phase = "starting"
	a.state.MessageKind = msgKindWarning
	a.state.Message = "Соединение прервано. Восстанавливаем подключение…"
	a.state.DisconnectSeq++
	a.notifyLocked()
	a.mu.Unlock()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-s.Done():
		return nil
	case <-timer.C:
		if s.Err() != nil {
			return nil
		}
		return serve(s)
	}
}

func (a *controller) finishSessionLocked(s *session, c config, err error, cancelled bool) {
	wasReady := a.state.Phase == "ready"
	if a.state.ConnectedAt != "" {
		if saveErr := a.captureTrafficLocked(time.Now()); saveErr != nil {
			err = errors.Join(err, fmt.Errorf("не удалось сохранить статистику: %w", saveErr))
		}
	}
	a.traffic.reset()
	a.state.ConnectedAt = ""
	a.state.SessionRx = 0
	a.state.SessionTx = 0
	a.state.RateRx = 0
	a.state.RateTx = 0
	s.err = err
	a.run = nil
	if a.reconnect && err == nil {
		a.notifyLocked()
		return
	}
	a.state.Phase = "idle"
	a.state.Message, a.state.MessageKind = disconnectedStatus()
	if err != nil {
		a.state.Phase = "error"
		a.state.Message = err.Error()
		a.state.MessageKind = msgKindError
		if !cancelled && wasReady {
			a.state.DisconnectSeq++
		}
	}
	a.notifyLocked()
}

func disconnectedStatus() (string, string) {
	const configuredProxy = 2 | 4 // Manual proxy or automatic configuration script.
	if flags, err := systemProxyFlags(nil); err == nil && flags&configuredProxy != 0 {
		return "NetBridge отключён. В Windows активен другой системный прокси.", msgKindWarning
	}
	return "Подключение остановлено", msgKindInfo
}

func waitPort(ctx context.Context, port int, exits <-chan error) error {
	timeout, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()
	dialer := net.Dialer{Timeout: 250 * time.Millisecond}
	for {
		conn, err := dialer.DialContext(timeout, "tcp4", loopback(port))
		if err == nil {
			conn.Close()
			return nil
		}
		select {
		case <-timeout.Done():
			return fmt.Errorf("порт %d не открылся: %w", port, timeout.Err())
		case err := <-exits:
			if err == nil {
				return errors.New("процесс проверки завершился до открытия порта")
			}
			return err
		case <-ticker.C:
		}
	}
}
