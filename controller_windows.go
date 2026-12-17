// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"path/filepath"
	"reflect"
	"slices"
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
	siteLogSeq          uint64
	NetworkWarning      string
	ProxyRestoreWarning string
	Phase               string           `json:"phase"`
	Message             string           `json:"message"`
	MessageKind         string           `json:"messageKind,omitempty"`
	Task                string           `json:"task"`
	Health              connectionHealth `json:"health,omitempty"`
	PolicySync          string           `json:"policySync,omitempty"`
	PolicyVersion       uint64           `json:"policyVersion,omitempty"`
	HealthWarning       string           // Persistent startup warning. status() adds current probe failures.
	CheckWarning        string
	StatsWarning        bool
	Issue               bool        `json:"issue"`
	TUN                 bool        `json:"tun"`
	CanStop             bool        `json:"canStop"`
	HTTPProxy           string      `json:"httpProxy"`
	SOCKSProxy          string      `json:"socksProxy"`
	ConnectedAt         string      `json:"connectedAt,omitempty"`
	SessionRx           uint64      `json:"sessionRx,omitempty"`
	SessionTx           uint64      `json:"sessionTx,omitempty"`
	RateRx              uint64      `json:"rateRx,omitempty"`
	RateTx              uint64      `json:"rateTx,omitempty"`
	TotalRx             uint64      `json:"totalRx,omitempty"`
	TotalTx             uint64      `json:"totalTx,omitempty"`
	Setup               setupStatus `json:"setup"`
	DisconnectSeq       uint64      `json:"-"`
	PublishedSeq        uint64
	NoticeSeq           uint64 `json:"-"`
}

// Only inputs used in buildFullVPSPolicyPayload belong in this cache.
type policyInputs struct {
	ip, dns, proxy string
	udp            bool
}

type policyHashCache struct {
	key  policyInputs
	hash string
}

func (memo *policyHashCache) current(c config) string {
	if c.AccessID != "" || c.SetupRequired {
		return ""
	}
	key := policyInputs{c.DoHIP, c.DNSDomains, c.ProxyDomains, c.UDPEnabled}
	if memo.key != key {
		memo.key, memo.hash = key, c.fullVPSPolicyHash()
	}
	return memo.hash
}

type controller struct {
	routeLogging               bool
	pendingSites               []siteVisit
	savedPolicy, runningPolicy policyHashCache
	mu                         sync.Mutex
	config                     config
	profile                    string
	primary                    string
	preset                     string
	work                       string
	rootWork                   string
	testID                     string
	tools                      string
	toolsTUN                   bool
	run                        *session
	taskDone                   chan struct{}
	reconnect                  bool
	state                      dashboard
	changed                    chan struct{}
	ctx                        context.Context
	cancel                     context.CancelFunc
	worker                     *tunWorker
	traffic                    trafficTracker
	trafficUnsavedRx           uint64
	trafficUnsavedTx           uint64
	lastTrafficSave            time.Time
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
	if state.Health.degraded() {
		state.HealthWarning = composeHealthWarning(state.HealthWarning, state.Health)
	}
	if state.HealthWarning == "" {
		state.HealthWarning = state.CheckWarning
	}
	if state.HealthWarning == "" {
		state.HealthWarning = state.NetworkWarning
	}
	if state.ProxyRestoreWarning != "" && state.Phase != "error" && state.Task == "" {
		state.Issue = true
		if state.Message == "" || state.MessageKind == msgKindInfo {
			state.Message = state.ProxyRestoreWarning
			state.MessageKind = msgKindWarning
		}
	}
	if state.Phase == "ready" && (state.HealthWarning != "" || state.Health.degraded()) {
		state.Issue = true
		if state.MessageKind != msgKindError {
			if state.HealthWarning != "" {
				state.Message = state.HealthWarning
			}
			state.MessageKind = msgKindWarning
		}
	}
	if state.StatsWarning && !state.Issue && state.Phase == "ready" && state.Task == "" {
		state.Issue = true
		state.Message = "Не удалось сохранить статистику. Повторим позже."
		state.MessageKind = msgKindWarning
	}
	state.TUN = a.toolsTUN
	state.CanStop = a.reconnect || (a.run != nil && a.run.Err() == nil)
	if a.config.AccessID == "" && !a.config.SetupRequired {
		curHash := a.savedPolicy.current(a.config)
		state.PolicyVersion = a.config.PublishedPolicyVersion
		switch {
		case curHash == "" || a.config.PublishedPolicyHash == "" || curHash != a.config.PublishedPolicyHash:
			state.PolicySync = "saved_unpublished"
		case a.run != nil && state.Phase == "ready" && a.runningPolicy.current(a.run.config) != curHash:
			state.PolicySync = "published_pending_apply"
		case a.run != nil && state.Phase == "ready":
			state.PolicySync = "applied"
		default:
			state.PolicySync = "published"
		}
	}
	if state.Phase == "ready" && a.run != nil && !a.run.config.LockLocalProxy {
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
		changed := a.state.RateRx != 0 || a.state.RateTx != 0
		a.state.RateRx, a.state.RateTx = 0, 0
		return changed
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

func (a *controller) flushTrafficLocked(now time.Time) (err error) {
	defer func() {
		if a.state.StatsWarning != (err != nil) {
			a.state.StatsWarning = err != nil
			a.notifyLocked()
		}
	}()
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
	managed := a.config.AccessID != ""
	if c.AccessID != a.config.AccessID {
		return errors.New("профиль изменился, обновите настройки")
	}
	if managed {
		if err := a.writeProfile(c); err != nil {
			return err
		}
	} else if err := a.effectiveConfig(c).validate(); err != nil {
		return err
	}
	service := a.run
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
		var appliedHash string
		var appliedVer uint64
		saved := "Профиль сохранён."
		if !managed {
			appliedHash, appliedVer, err = publishDomainsWithVersion(a.ctx, c)
			saved = "Профиль сохранён, домены опубликованы."
			if err == nil {
				c.PublishedPolicyHash = appliedHash
				c.PublishedPolicyVersion = appliedVer
			}
		}
		a.mu.Lock()
		if !managed && err == nil {
			if err = a.writeProfile(c); err != nil {
				err = fmt.Errorf("VPS обновлён, локальная запись не удалась. Повторите сохранение. %w", err)
			} else {
				a.state.PublishedSeq++
			}
		}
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
			a.state.NoticeSeq++
			a.state.Message = "Изменения не сохранены. " + err.Error()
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

func (a *controller) effectiveConfigFrom(c config, work, preset string) config {
	c.Transport = "global"
	c.DNSEnabled = true
	if c.AccessID != "" {
		c.Access = nil
		c.BackupAccess = nil
		if saved, err := loadStoredAccess(work, c.AccessID); err == nil {
			c.Access = &saved.Connection
		}
		if c.BackupAccessID != "" && c.BackupAccessID != c.AccessID && c.findProfile(c.BackupAccessID) != nil {
			if backup, err := loadStoredAccess(work, c.BackupAccessID); err == nil && c.Access != nil && backup.Connection.Server.Server != c.Access.Server.Server {
				c.BackupAccess = &backup.Connection
			}
		}
		return c
	}
	if c.HTTPSProxy == "" {
		c.HTTPSProxy = preset
	}
	if c.UDPEnabled {
		c.loadHysteriaProfiles(work)
	}
	return c
}

func (a *controller) effectiveConfig(c config) config {
	return a.effectiveConfigFrom(c, a.work, a.preset)
}

func (a *controller) downloadLocked(c config, connect bool) {
	done := make(chan struct{})
	toolsDir := a.tools
	a.taskDone = done
	a.state.Task = "download"
	a.state.Phase = "idle"
	a.state.Issue = false
	a.state.MessageKind = msgKindInfo
	a.state.Message = "Проверяем компоненты и загружаем недостающие…"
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
		a.toolsTUN = failure == nil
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
	if err := a.ctx.Err(); err != nil {
		a.mu.Unlock()
		return err
	}
	if a.run != nil || a.taskDone != nil {
		a.mu.Unlock()
		return errors.New("дождитесь завершения текущей операции")
	}
	snap := a.config
	snap.Profiles = slices.Clone(a.config.Profiles)
	work, preset := a.work, a.preset
	a.mu.Unlock()

	// Perform DPAPI decryption and sing-box config validation outside a.mu
	// so UI polling and status queries never block on disk or crypto I/O.
	c := a.effectiveConfigFrom(snap, work, preset)
	if err := c.validate(); err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ctx.Err(); err != nil {
		return err
	}
	if a.run != nil || a.taskDone != nil {
		return errors.New("дождитесь завершения текущей операции")
	}
	if a.work != work || a.preset != preset || !reflect.DeepEqual(a.config, snap) {
		return errors.New("профиль изменился, повторите подключение")
	}
	a.config = c
	a.downloadLocked(c, true)
	return nil
}

func (a *controller) launchLocked() error {
	if err := a.ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.run = &session{Context: ctx, cancel: cancel, done: make(chan struct{}), config: a.config}
	a.state.Phase = "starting"
	a.state.Health = connectionHealth{}
	a.state.HealthWarning = ""
	a.state.CheckWarning = ""
	a.state.NetworkWarning = ""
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

// Reuse the regular profile-switch lifecycle, including cancellation during teardown.
func (a *controller) reconnectLocked(service *session, message, cancelledMessage string) {
	done := make(chan struct{})
	a.taskDone = done
	a.reconnect = true
	a.state.Task = "apply"
	a.state.Phase = "stopping"
	a.state.Issue = false
	a.state.MessageKind = msgKindInfo
	a.state.Message = message
	a.notifyLocked()
	service.cancel()
	go func() {
		defer close(done)
		<-service.done
		a.mu.Lock()
		defer a.mu.Unlock()
		if service.err != nil {
			a.state.Phase = "error"
			a.state.Issue = true
			a.state.MessageKind = msgKindError
			a.state.Message = service.err.Error()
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
			a.state.Message = cancelledMessage
		}
		a.reconnect = false
		a.taskDone = nil
		a.state.Task = ""
		a.notifyLocked()
	}()
}

func (a *controller) setRouteLogging(enabled, confirmRestart bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ctx.Err(); err != nil {
		return err
	}
	if a.routeLogging == enabled {
		return nil
	}
	if a.taskDone != nil || (a.run != nil && (!confirmRestart || a.state.Phase != "ready")) {
		return errors.New("дождитесь завершения текущей операции")
	}
	if err := setBoolPreference("RouteLogging", enabled); err != nil {
		return err
	}
	a.routeLogging = enabled
	a.pendingSites = nil
	if a.run != nil {
		a.reconnectLocked(a.run, "Применяем настройки журнала…", "Подключение остановлено")
	}
	return nil
}

func (a *controller) receiveSites(s *session, batch []siteVisit) {
	if len(batch) > siteBatchSize {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.routeLogging || a.run != s || s.Err() != nil || a.state.Phase != "ready" {
		return
	}
	for _, v := range batch {
		if v.valid() && len(a.pendingSites) < maxEventLogEntries {
			a.pendingSites = append(a.pendingSites, v)
		}
	}
	if len(a.pendingSites) > 0 {
		a.state.siteLogSeq++
		a.notifyLocked()
	}
}

func (a *controller) takeSites() []siteVisit {
	a.mu.Lock()
	defer a.mu.Unlock()
	sites := a.pendingSites
	a.pendingSites = nil
	return sites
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
		message, kind, health := checkGlobalDetailed(service.Context, c)
		a.mu.Lock()
		defer a.mu.Unlock()
		a.taskDone = nil
		a.state.Task = ""
		if a.run == service && a.state.Phase == "ready" {
			a.setCheckResultLocked(message, kind, health)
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

// Retry confirmed child crashes with bounded backoff. A failed cleanup, a
// missing worker, a cancelled start or a pending profile change must win.
func (a *controller) serveWithRecovery(s *session, serve func(*session) error, delay time.Duration) error {
	for attempt := 0; ; attempt++ {
		err := serve(s)
		if _, ok := err.(retryableTunExit); !ok || attempt >= 4 {
			return err
		}
		a.mu.Lock()
		if a.run != s || s.Err() != nil || a.worker == nil || a.state.Phase != "ready" || a.taskDone != nil || a.reconnect {
			a.mu.Unlock()
			return err
		}
		_ = a.captureTrafficLocked(time.Now())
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
		wait := min(delay<<attempt, 30*time.Second)
		if wait > 0 {
			wait += time.Duration(rand.Int64N(int64(wait/5 + 1)))
		}
		timer := time.NewTimer(wait)
		select {
		case <-s.Done():
			timer.Stop()
			return nil
		case <-timer.C:
			if s.Err() != nil {
				return nil
			}
			continue
		}
	}
}

func (a *controller) finishSessionLocked(s *session, c config, err error, cancelled bool) {
	wasReady := a.state.Phase == "ready"
	if a.state.ConnectedAt != "" {
		_ = a.captureTrafficLocked(time.Now())
	}
	a.traffic.reset()
	a.state.ConnectedAt = ""
	a.state.Health = connectionHealth{}
	a.state.HealthWarning = ""
	a.state.CheckWarning = ""
	a.state.NetworkWarning = ""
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

const networkChangedWarning = "Изменилась доступность IPv6. Переподключитесь для обновления правил DNS."
const relayUnavailable = "Не удалось подтвердить доступ через VPS. Проверьте соединение."
const udpRelayUnavailable = "UDP через VPS не подтверждён. Голосовые и игровые соединения могут не работать."
const dnsUnavailable = "Системный DNS не подтвердил маршрутизацию выбранных доменов."

// Automatic checks replace only the components that they actually measure.
// Direct and selected-site HTTPS failures require a new manual check.
func (a *controller) setCheckResultLocked(message, kind string, health connectionHealth) {
	a.state.Health = health
	a.state.Message, a.state.MessageKind = message, kind
	a.state.CheckWarning = ""
	if kind == msgKindError && (!health.degraded() || (health.TCP == healthDegraded && health.VPS == healthOK)) {
		a.state.CheckWarning = message
	}
	a.state.NoticeSeq++
}

func composeHealthWarning(base string, h connectionHealth) string {
	var parts []string
	if base != "" {
		parts = append(parts, base)
	}
	if h.Adapter == healthError {
		parts = append(parts, "Адаптер NetBridge недоступен")
	}
	if h.VPS == healthDegraded || h.VPS == healthError || h.TCP == healthDegraded || h.TCP == healthError {
		parts = append(parts, relayUnavailable)
	} else {
		if h.DNS == healthDegraded || h.DNS == healthError {
			parts = append(parts, dnsUnavailable)
		}
		if h.UDP == healthDegraded || h.UDP == healthError {
			parts = append(parts, udpRelayUnavailable)
		}
	}
	return strings.Join(parts, " ")
}

// Relay reachability is separate from the state of the adapter and manual diagnostics.
func (a *controller) watchRelay(ctx context.Context, s *session, c config, initial string, initialHealth connectionHealth) {
	base := initial
	lastFull := time.Now()
	health := initialHealth
	if health.Adapter == "" {
		health.Adapter = healthOK
	}
	if !c.UDPEnabled {
		health.UDP = healthDisabled
	}
	changes := watchNetworkInterfaceChanges(ctx)
	startIPv6 := physicalIPv6Available()
	changed := false
	for {
		degraded := health.degraded()
		delay := 2 * time.Minute
		if degraded {
			delay = 20 * time.Second
		}
		netEvent := false
		select {
		case <-ctx.Done():
			return
		case <-changes:
			netEvent = true
			// Collapse bursts and wait for address assignment before checking.
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			select {
			case <-changes:
			default:
			}
			if next := physicalIPv6Available() != startIPv6; next != changed {
				changed = next
				flushWindowsDNS()
				a.mu.Lock()
				if ctx.Err() != nil || a.run != s || a.state.Phase != "ready" {
					a.mu.Unlock()
					return
				}
				a.state.NetworkWarning = ""
				if changed {
					a.state.NetworkWarning = networkChangedWarning
					a.state.NoticeSeq++
				}
				a.notifyLocked()
				a.mu.Unlock()
			}
		case <-time.After(delay):
		}
		a.mu.Lock()
		if ctx.Err() != nil || a.run != s || a.state.Phase != "ready" {
			a.mu.Unlock()
			return
		}
		health = a.state.Health
		a.mu.Unlock()
		nextHealth := health
		if !tunnelInterfaceReady() {
			// Avoid sending a selected DNS probe to Windows after TUN disappears.
			nextHealth = connectionHealth{Adapter: healthError}
			if !c.UDPEnabled {
				nextHealth.UDP = healthDisabled
			}
		} else {
			// Keep checking the other components on their normal schedule
			// even if one of them has been degraded for a long time.
			full := netEvent || !degraded || time.Since(lastFull) >= 2*time.Minute
			if full {
				lastFull = time.Now()
			}
			nextHealth.Adapter = healthOK
			probe, cancel := context.WithTimeout(ctx, 20*time.Second)
			nextHealth = probeRelayHealth(probe, c, nextHealth, full)
			cancel()
		}
		if nextHealth == health {
			continue
		}
		warning := composeHealthWarning(base, nextHealth)
		a.mu.Lock()
		if ctx.Err() != nil || a.run != s || a.state.Phase != "ready" {
			a.mu.Unlock()
			return
		}
		if a.state.Health != health || a.state.Task == "check" {
			health = a.state.Health
			a.mu.Unlock()
			continue
		}
		health = nextHealth
		a.state.Health = health
		if a.state.Task == "" {
			if warning != "" {
				a.state.Message = warning
				a.state.MessageKind = msgKindWarning
				a.state.Issue = true
			} else {
				a.state.Issue = false
				a.state.Message = "Доступ через VPS подтверждён"
				a.state.MessageKind = msgKindSuccess
			}
			a.state.NoticeSeq++
		}
		a.notifyLocked()
		a.mu.Unlock()
	}
}
