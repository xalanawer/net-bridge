// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/kirpicheff/anyui"
)

const maxEventLogEntries = 250

type eventLog struct {
	entries    []anyui.LogEntry
	followTail bool
	lastPhase  string
	lastMsg    string
	lastSetup  string
	lastErr    string
	now        func() time.Time
}

func (l *eventLog) ensureInit() {
	if l.entries == nil {
		l.entries = make([]anyui.LogEntry, 0, 32)
		l.followTail = true
	}
}

func (l *eventLog) currentTime() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

func (l *eventLog) add(level anyui.LogLevel, text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	l.ensureInit()
	// Avoid duplicating consecutive identical messages.
	if n := len(l.entries); n > 0 && l.entries[n-1].Text == text && l.entries[n-1].Level == level {
		return
	}
	l.appendEntry(level, text)
}

// Repeated connections are already coalesced in the worker for a short
// interval. The event log's permanent adjacent-line filter is for status only.
func (l *eventLog) addSite(v siteVisit) {
	if !v.valid() {
		return
	}
	l.ensureInit()
	l.appendEntry(anyui.LogInfo, "["+v.Via+"] "+v.Host)
}

func (l *eventLog) clearSites() {
	l.entries = slices.DeleteFunc(l.entries, func(e anyui.LogEntry) bool {
		return strings.HasPrefix(e.Text, "["+viaDNS+"] ") || strings.HasPrefix(e.Text, "["+viaProxy+"] ") ||
			strings.HasPrefix(e.Text, "["+viaDNSProxy+"] ") || strings.HasPrefix(e.Text, "["+viaDNSDirect+"] ")
	})
}

func (l *eventLog) appendEntry(level anyui.LogLevel, text string) {
	l.entries = append(l.entries, anyui.LogEntry{
		Level:     level,
		Timestamp: l.currentTime().Format("15:04:05"),
		Text:      text,
	})
	if len(l.entries) > maxEventLogEntries {
		l.entries = slices.Delete(l.entries, 0, len(l.entries)-maxEventLogEntries)
	}
}

func (l *eventLog) recordState(state dashboard, tr *uiStrings, lang string) {
	l.ensureInit()
	if state.Phase != l.lastPhase {
		prev := l.lastPhase
		l.lastPhase = state.Phase
		switch state.Phase {
		case "ready":
			if state.HealthWarning == "" {
				l.add(anyui.LogInfo, tr.LogEventConnected)
			}
		case "error":
			msg := localizeBackendMessage(lang, state.Message)
			if msg == "" {
				msg = tr.PhaseError
			}
			l.add(anyui.LogError, msg)
		case "idle":
			if prev != "" && prev != "idle" {
				l.add(anyui.LogInfo, tr.LogEventStopped)
			}
		}
	}
	if state.Message != "" && state.Message != l.lastMsg {
		l.lastMsg = state.Message
		level := anyui.LogInfo
		if state.Phase == "error" || state.MessageKind == msgKindError {
			level = anyui.LogError
		} else if state.Issue || state.MessageKind == msgKindWarning {
			level = anyui.LogWarn
		}
		l.add(level, localizeBackendMessage(lang, state.Message))
	}
	if state.Setup.Error != "" && state.Setup.Error != l.lastErr {
		l.lastErr = state.Setup.Error
		l.add(anyui.LogError, localizeBackendMessage(lang, state.Setup.Error))
	} else if state.Setup.Message != "" && state.Setup.Message != l.lastSetup {
		l.lastSetup = state.Setup.Message
		l.add(anyui.LogInfo, localizeBackendMessage(lang, state.Setup.Message))
	}
}

func (l *eventLog) errorCount() int {
	n := 0
	for _, entry := range l.entries {
		if entry.Level == anyui.LogError {
			n++
		}
	}
	return n
}

func (l *eventLog) clear() {
	clear(l.entries)
	l.entries = l.entries[:0]
	l.lastMsg = ""
	l.lastErr = ""
	l.lastSetup = ""
}

func (l *eventLog) plainText() string {
	var b strings.Builder
	for i, e := range l.entries {
		if i > 0 {
			b.WriteByte('\n')
		}
		tag := "INFO"
		switch e.Level {
		case anyui.LogWarn:
			tag = "WARN"
		case anyui.LogError:
			tag = "ERR"
		case anyui.LogDebug:
			tag = "DBG"
		}
		fmt.Fprintf(&b, "%s [%s] %s", e.Timestamp, tag, e.Text)
	}
	return b.String()
}
