// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

type trafficSample struct {
	RxBytes uint64
	TxBytes uint64
}

type trafficTracker struct {
	reader      func() (trafficSample, bool)
	cachedIndex atomic.Uint32
	hasPrev     bool
	prev        trafficSample
	prevTime    time.Time
	sessionRx   uint64
	sessionTx   uint64
	rateRx      uint64
	rateTx      uint64
}

func readTunnelTrafficByIndex(idx uint32) (trafficSample, bool) {
	if idx == 0 {
		return trafficSample{}, false
	}
	var row windows.MibIfRow2
	row.InterfaceIndex = idx
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row); err != nil {
		return trafficSample{}, false
	}
	if !strings.EqualFold(windows.UTF16ToString(row.Alias[:]), tunnelName) {
		return trafficSample{}, false
	}
	return trafficSample{
		RxBytes: row.InOctets,
		TxBytes: row.OutOctets,
	}, true
}

func readTunnelTrafficCached(cache *atomic.Uint32) (trafficSample, bool) {
	if cache != nil {
		if idx := cache.Load(); idx != 0 {
			if s, ok := readTunnelTrafficByIndex(idx); ok {
				return s, true
			}
			cache.Store(0)
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return trafficSample{}, false
	}
	for _, iface := range ifaces {
		if !strings.EqualFold(iface.Name, tunnelName) {
			continue
		}
		var row windows.MibIfRow2
		row.InterfaceIndex = uint32(iface.Index)
		if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row); err != nil {
			return trafficSample{}, false
		}
		if cache != nil {
			cache.Store(uint32(iface.Index))
		}
		return trafficSample{
			RxBytes: row.InOctets,
			TxBytes: row.OutOctets,
		}, true
	}
	return trafficSample{}, false
}

func (t *trafficTracker) sample() (trafficSample, bool) {
	if t.reader != nil {
		return t.reader()
	}
	return readTunnelTrafficCached(&t.cachedIndex)
}

func (t *trafficTracker) reset() {
	t.cachedIndex.Store(0)
	t.hasPrev = false
	t.prev = trafficSample{}
	t.prevTime = time.Time{}
	t.sessionRx = 0
	t.sessionTx = 0
	t.rateRx = 0
	t.rateTx = 0
}

func (t *trafficTracker) baseline(now time.Time) {
	t.reset()
	if s, ok := t.sample(); ok {
		t.hasPrev = true
		t.prev = s
		t.prevTime = now
	}
}

func (t *trafficTracker) applySample(now time.Time, cur trafficSample, found bool) (deltaRx, deltaTx, sessionRx, sessionTx, rateRx, rateTx uint64, ok bool) {
	if !found {
		t.rateRx = 0
		t.rateTx = 0
		return 0, 0, t.sessionRx, t.sessionTx, 0, 0, false
	}
	if !t.hasPrev {
		t.hasPrev = true
		t.prev = cur
		t.prevTime = now
		return 0, 0, t.sessionRx, t.sessionTx, 0, 0, true
	}
	if cur.RxBytes >= t.prev.RxBytes {
		deltaRx = cur.RxBytes - t.prev.RxBytes
	} else {
		deltaRx = cur.RxBytes
	}
	if cur.TxBytes >= t.prev.TxBytes {
		deltaTx = cur.TxBytes - t.prev.TxBytes
	} else {
		deltaTx = cur.TxBytes
	}
	dt := now.Sub(t.prevTime).Seconds()
	if dt > 0.05 {
		t.rateRx = uint64(float64(deltaRx) / dt)
		t.rateTx = uint64(float64(deltaTx) / dt)
	} else {
		t.rateRx = 0
		t.rateTx = 0
	}
	t.sessionRx += deltaRx
	t.sessionTx += deltaTx
	t.prev = cur
	t.prevTime = now
	return deltaRx, deltaTx, t.sessionRx, t.sessionTx, t.rateRx, t.rateTx, true
}

func formatBytes(lang string, n uint64) string {
	en := normalizeLanguage(lang) == langEN
	unitsRU := []string{"Б", "КБ", "МБ", "ГБ", "ТБ"}
	unitsEN := []string{"B", "KB", "MB", "GB", "TB"}
	units := unitsRU
	if en {
		units = unitsEN
	}
	if n < 1024 {
		return fmt.Sprintf("%d %s", n, units[0])
	}
	val := float64(n)
	idx := 0
	for val >= 1024 && idx < len(units)-1 {
		val /= 1024
		idx++
	}
	if val >= 100 {
		return fmt.Sprintf("%.0f %s", val, units[idx])
	}
	if val >= 10 {
		return fmt.Sprintf("%.1f %s", val, units[idx])
	}
	return fmt.Sprintf("%.2f %s", val, units[idx])
}

func formatRate(lang string, bytesPerSec uint64) string {
	if normalizeLanguage(lang) == langEN {
		return formatBytes(lang, bytesPerSec) + "/s"
	}
	return formatBytes(lang, bytesPerSec) + "/с"
}

func formatTimestampShort(lang, rfc3339 string, now time.Time) string {
	rfc3339 = strings.TrimSpace(rfc3339)
	if rfc3339 == "" {
		return ""
	}
	parsed, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return ""
	}
	loc := now.Location()
	if loc == nil {
		loc = time.Local
	}
	local := parsed.In(loc)
	ref := now.In(loc)
	if local.Year() == ref.Year() && local.YearDay() == ref.YearDay() {
		if normalizeLanguage(lang) == langEN {
			return "today, " + local.Format("15:04")
		}
		return "сегодня, " + local.Format("15:04")
	}
	if normalizeLanguage(lang) == langEN {
		return local.Format("2006-01-02 15:04")
	}
	return local.Format("02.01.2006 15:04")
}
