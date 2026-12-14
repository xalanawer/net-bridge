// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/kirpicheff/anyui"
)

type uiToast struct {
	id        uint64
	text      string
	kind      calloutKind
	createdAt time.Time
	duration  time.Duration
}

const (
	toastFadeIn  = 140 * time.Millisecond
	toastFadeOut = 220 * time.Millisecond
)

func (d *desktop) showToast(text string, kind calloutKind, duration time.Duration) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	if duration <= 0 {
		if kind == calloutError || kind == calloutWarning {
			duration = 5000 * time.Millisecond
		} else {
			duration = 3500 * time.Millisecond
		}
	}
	now := d.now()
	for i := range d.toasts {
		if d.toasts[i].text == text && d.toasts[i].kind == kind {
			d.toasts[i].createdAt = now
			d.toasts[i].duration = duration
			d.scheduleToastWake(now)
			return
		}
	}
	d.nextToastID++
	d.toasts = append(d.toasts, uiToast{
		id:        d.nextToastID,
		text:      text,
		kind:      kind,
		createdAt: now,
		duration:  duration,
	})
	if len(d.toasts) > 2 {
		d.toasts = d.toasts[len(d.toasts)-2:]
	}
	d.scheduleToastWake(now)
}

func (d *desktop) stopToastTimer() {
	d.toastWakeMu.Lock()
	if d.toastWakeTimer != nil {
		d.toastWakeTimer.Stop()
		d.toastWakeTimer = nil
	}
	d.toastWakeAt = time.Time{}
	d.toastWakeMu.Unlock()
}

func (d *desktop) scheduleToastWake(now time.Time) {
	if d.app == nil || len(d.toasts) == 0 {
		d.stopToastTimer()
		return
	}
	var nextDelay time.Duration
	hasWait := false
	for _, t := range d.toasts {
		elapsed := now.Sub(t.createdAt)
		if elapsed < toastFadeIn || elapsed >= t.duration-toastFadeOut {
			// Active fade frame: uiMotion handles 60fps ticking.
			return
		}
		wait := (t.duration - toastFadeOut) - elapsed
		if wait < 10*time.Millisecond {
			wait = 10 * time.Millisecond
		}
		if !hasWait || wait < nextDelay {
			nextDelay = wait
			hasWait = true
		}
	}
	if !hasWait {
		return
	}
	target := now.Add(nextDelay)
	d.toastWakeMu.Lock()
	if d.toastWakeTimer != nil && !d.toastWakeAt.IsZero() {
		diff := target.Sub(d.toastWakeAt)
		if diff < 0 {
			diff = -diff
		}
		if diff < 50*time.Millisecond {
			d.toastWakeMu.Unlock()
			return
		}
		d.toastWakeTimer.Stop()
	}
	d.toastWakeAt = target
	app := d.app
	done := d.done
	d.toastWakeTimer = time.AfterFunc(nextDelay, func() {
		if done != nil {
			select {
			case <-done:
				return
			default:
			}
		}
		if app != nil {
			app.Dispatch(func() {})
		}
	})
	d.toastWakeMu.Unlock()
}

// drawToasts renders minimal, compact floating pill notifications at the
// top-center of the workspace without shifting layout or bloating into cards.
func (d *desktop) drawToasts(u *anyui.UI) {
	d.toastOverlayCount = 0
	if len(d.toasts) == 0 {
		return
	}
	now := d.now()
	alive := d.toasts[:0]
	for _, t := range d.toasts {
		if now.Sub(t.createdAt) < t.duration {
			alive = append(alive, t)
		}
	}
	d.toasts = alive
	if len(d.toasts) == 0 {
		d.stopToastTimer()
		return
	}

	c := u.Canvas()
	if c == nil || c.Width <= 0 || c.Height <= 0 {
		return
	}

	winW := int(u.PxToDp(anyui.Px(c.Width)))
	leftEdge := 0
	if d.isMainShellPage() && !d.view.NeedsSetup && anyui.Dp(winW) >= compactBreakpoint {
		leftEdge = int(sidebarWidth)
	}
	workW := max(winW-leftEdge, 200)
	maxPillW := min(workW-32, 420)
	if maxPillW < 180 {
		maxPillW = max(workW-16, 140)
	}

	curY := int(titleBarHeight) + 10
	if !d.frameless {
		curY = 12
	}
	if d.view.TestClient {
		curY += 36
	}

	needFadeTick := false

	for _, t := range d.toasts {
		toast := t
		elapsed := now.Sub(toast.createdAt)
		alpha := float32(1)
		slideY := float32(0)
		if elapsed < toastFadeIn {
			p := float32(elapsed) / float32(toastFadeIn)
			if p < 0 {
				p = 0
			}
			alpha = p
			slideY = (1 - p) * -6
			needFadeTick = true
		} else if rem := toast.duration - elapsed; rem < toastFadeOut {
			p := float32(rem) / float32(toastFadeOut)
			if p < 0 {
				p = 0
			}
			alpha = p
			slideY = (1 - p) * -4
			needFadeTick = true
		}

		// Estimate compact pill width and wrapped line count (~6.8dp/rune at 12dp font).
		runeCount := len([]rune(toast.text))
		estW := (runeCount*14)/2 + 64
		if estW < 140 {
			estW = 140
		}
		if estW > maxPillW {
			estW = maxPillW
		}
		textW := max(estW-50, 40)
		charsPerLine := max((textW*10)/74, 14)
		lines := (runeCount + charsPerLine - 1) / charsPerLine
		if lines < 1 {
			lines = 1
		}
		if lines > 4 {
			lines = 4
		}
		pillH := 32
		if lines > 1 {
			pillH = 14 + lines*16
		}

		pillX := leftEdge + (workW-estW)/2
		pillY := curY + int(slideY)
		pillDp := anyui.Rect{X: pillX, Y: pillY, W: estW, H: pillH}
		pillPx := anyui.Rect{
			X: u.Scale(anyui.Dp(pillDp.X)).Int(),
			Y: u.Scale(anyui.Dp(pillDp.Y)).Int(),
			W: u.Scale(anyui.Dp(pillDp.W)).Int(),
			H: u.Scale(anyui.Dp(pillDp.H)).Int(),
		}

		dotCol := uiPalette.TextSecondary
		borderCol := uiPalette.BorderHover
		textCol := uiPalette.TextPrimary
		switch toast.kind {
		case calloutSuccess:
			dotCol = uiPalette.StatusSuccess
			borderCol = uiPalette.StatusSuccessBorder
		case calloutWarning:
			dotCol = uiPalette.StatusWarning
			borderCol = uiPalette.StatusWarningBorder
		case calloutError:
			dotCol = uiPalette.StatusDanger
			borderCol = uiPalette.StatusDangerBorder
			textCol = uiPalette.StatusDangerText
		}

		d.toastOverlayCount++
		u.PushOverlay(pillDp, func() {
			scaleA := func(col anyui.Color) anyui.Color {
				return col.WithAlpha(uint8(float32(col.A) * alpha))
			}

			rad := float32(pillH) / 2
			if pillH > 34 {
				rad = radiusMD
			}
			c.DrawBoxShadowOuter(pillPx, anyui.BoxShadow{
				OffsetY: u.ScaleF(4),
				Blur:    u.ScaleF(14),
				Color:   anyui.RGBA(0, 0, 0, uint8(165*alpha)),
				Radii:   anyui.UniformRadii(u.ScaleF(rad)),
			})
			c.DrawRoundedBox(pillPx, u.ScaleF(rad), scaleA(uiPalette.BgElevated), 1, scaleA(borderCol))

			// Crisp status dot on left
			dotCX := float32(pillPx.X) + u.ScaleF(14)
			dotCY := float32(pillPx.Y) + float32(pillPx.H)/2
			c.FillCircle(dotCX, dotCY, u.ScaleF(3.2), scaleA(dotCol))

			// Text in center
			textBox := anyui.Rect{X: pillDp.X + 24, Y: pillDp.Y, W: max(pillDp.W-50, 40), H: pillDp.H}
			u.LayoutRect(textBox, func() {
				u.RowCentered(0, anyui.Dp(pillDp.H), func() {
					opts := []anyui.Option{
						anyui.FontSize(fontCaption),
						anyui.TextColor(scaleA(textCol)),
						anyui.FillWidth(),
					}
					if pillH > 34 {
						opts = append(opts, anyui.WordWrap())
					} else {
						opts = append(opts, anyui.Ellipsis())
					}
					u.Label(toast.text, opts...)
				})
			})

			// Compact dismiss button on right
			closeBox := anyui.Rect{X: pillDp.X + pillDp.W - 24, Y: pillDp.Y + (pillDp.H-20)/2, W: 20, H: 20}
			u.LayoutRect(closeBox, func() {
				if uiIconButton(u, fmt.Sprintf("toast-x-%d", toast.id), svgClose, 20, true, false,
					anyui.Radius(10), anyui.TextColor(scaleA(uiPalette.TextMuted)), anyui.HoverTextColor(scaleA(uiPalette.TextPrimary))) {
					filtered := d.toasts[:0]
					for _, item := range d.toasts {
						if item.id != toast.id {
							filtered = append(filtered, item)
						}
					}
					d.toasts = filtered
					u.RequestRedraw()
				}
			})
		})

		curY += pillH + 6
	}

	if needFadeTick {
		d.motion.active = true
	} else {
		d.scheduleToastWake(now)
	}
}
