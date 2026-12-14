// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kirpicheff/anyui"
)

type motionEntry struct {
	value  float32
	target float32
}

// uiMotion provides smooth, short (100-200ms) exponential transitions that
// tick at ~60fps ONLY while an animation is actively changing and the window
// is visible, dropping to zero wakeups / zero CPU load immediately once
// settled or hidden/minimized.
type uiMotion struct {
	items       map[string]*motionEntry
	lastFrame   time.Time
	dt          float32
	active      bool
	busyPhase   float32
	shouldTick  func() bool
	visible     atomic.Bool
	visInit     atomic.Bool
	pending     atomic.Bool
	resetClock  atomic.Bool
	tickerMu    sync.Mutex
	tickerAlive bool
	stopCh      chan struct{}
}

func (m *uiMotion) setVisible(visible bool) {
	m.visInit.Store(true)
	m.visible.Store(visible)
	if !visible {
		m.stop()
	}
}

func (m *uiMotion) canTick() bool {
	if m.visInit.Load() && !m.visible.Load() {
		return false
	}
	if m.shouldTick != nil && !m.shouldTick() {
		return false
	}
	return true
}

func (m *uiMotion) beginFrame(now time.Time) {
	if m.items == nil {
		m.items = make(map[string]*motionEntry)
	}
	if m.resetClock.Swap(false) || m.lastFrame.IsZero() {
		m.dt = 1.0 / 60.0
	} else {
		dt := float32(now.Sub(m.lastFrame).Seconds())
		if dt < 0 {
			dt = 0
		}
		if dt > 0.05 {
			dt = 0.05
		}
		m.dt = dt
	}
	m.lastFrame = now
	m.active = false
}

// float smoothly interpolates key toward target over roughly durSec seconds.
// On first use, it snaps directly to target to avoid jitter on initial paint.
func (m *uiMotion) float(key string, target, durSec float32) float32 {
	if m.items == nil {
		m.items = make(map[string]*motionEntry)
	}
	entry, ok := m.items[key]
	if !ok {
		m.items[key] = &motionEntry{value: target, target: target}
		return target
	}
	entry.target = target
	diff := target - entry.value
	if math.Abs(float64(diff)) < 0.002 {
		entry.value = target
		return target
	}
	if durSec <= 0 {
		entry.value = target
		return target
	}
	k := float32(1.0 - math.Exp(float64(-m.dt*6.5/durSec)))
	if k > 1 {
		k = 1
	}
	if k < 0 {
		k = 0
	}
	entry.value += diff * k
	if math.Abs(float64(target-entry.value)) < 0.002 {
		entry.value = target
	} else {
		m.active = true
	}
	return entry.value
}

// pulse advances a cyclic 0..1 phase ONLY while busy is true (used for active
// connecting / loading indicators). When busy is false, it stops completely.
func (m *uiMotion) pulse(busy bool, speed float32) float32 {
	if !busy {
		m.busyPhase = 0
		return 0
	}
	m.busyPhase += m.dt * speed
	if m.busyPhase >= 1 {
		m.busyPhase -= float32(math.Floor(float64(m.busyPhase)))
	}
	m.active = true
	return m.busyPhase
}

func (m *uiMotion) endFrame(app *anyui.App, done <-chan struct{}) {
	if app == nil || done == nil {
		return
	}
	m.tickerMu.Lock()
	defer m.tickerMu.Unlock()
	if m.active && m.canTick() {
		if m.tickerAlive {
			return
		}
		m.tickerAlive = true
		stop := make(chan struct{})
		m.stopCh = stop
		go func() {
			ticker := time.NewTicker(16 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-stop:
					return
				case <-ticker.C:
					if !m.canTick() {
						m.stop()
						return
					}
					if !m.pending.CompareAndSwap(false, true) {
						continue
					}
					app.Dispatch(func() {
						m.pending.Store(false)
					})
				}
			}
		}()
		return
	}
	if m.tickerAlive {
		m.tickerAlive = false
		if m.stopCh != nil {
			close(m.stopCh)
			m.stopCh = nil
		}
		m.resetClock.Store(true)
	}
}

func (m *uiMotion) stop() {
	m.tickerMu.Lock()
	defer m.tickerMu.Unlock()
	if m.tickerAlive && m.stopCh != nil {
		close(m.stopCh)
		m.stopCh = nil
		m.tickerAlive = false
	}
	m.pending.Store(false)
	m.resetClock.Store(true)
}
