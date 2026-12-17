// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/kirpicheff/anyui"
)

type navEntry struct {
	page         desktopPage
	id           string
	label        string
	compactLabel string
	icon         string
}

func (d *desktop) sidebarTopNavEntries() []navEntry {
	tr := d.tr()
	return []navEntry{
		{page: pageDashboard, id: "nav-home", label: tr.NavHome, compactLabel: tr.NavHome, icon: svgPower},
		{page: pageRouting, id: "nav-routing", label: tr.NavRouting, compactLabel: tr.NavRoutingCompact, icon: svgRoute},
		{page: pageSettings, id: "nav-settings", label: tr.NavSettings, compactLabel: tr.NavSettings, icon: svgSettings},
	}
}

func (d *desktop) navEntries() []navEntry {
	tr := d.tr()
	return append(d.sidebarTopNavEntries(), navEntry{
		page: pageLogs, id: "nav-logs", label: tr.NavLogs, compactLabel: tr.NavLogs, icon: svgLog,
	})
}

func (d *desktop) isCompact(u *anyui.UI) bool {
	return anyui.Dp(u.CurrentArea().W) < compactBreakpoint
}

func (d *desktop) drawMainShell(u *anyui.UI) {
	if d.isCompact(u) {
		if d.page == pageServer {
			u.PaddingXY(14, 12, func() { d.drawServer(u, true) })
			return
		}
		u.DockBottom(0, bottomNavHeight, func() {
			d.drawWorkspace(u, true)
		}, func() {
			d.drawCompactNav(u)
		})
		return
	}

	u.RowFlex(0, 0,
		anyui.FlexItem{FixedDp: sidebarWidth, Fn: func() {
			d.drawSidebar(u)
		}},
		anyui.FlexItem{Weight: 1, Fn: func() {
			d.drawWorkspace(u, false)
		}},
	)
}

func (d *desktop) drawWorkspace(u *anyui.UI, compact bool) {
	if d.page == pageDashboard {
		d.drawConnection(u, compact)
		return
	}
	padX, padY := anyui.Dp(24), anyui.Dp(18)
	if compact {
		padX, padY = 14, 12
	}
	u.PaddingXY(padX, padY, func() {
		switch d.page {
		case pageRouting:
			d.drawRouting(u, compact)
		case pageLogs:
			d.drawLogs(u, compact)
		case pageSettings:
			u.ScrollView("settings", func() {
				d.drawSettings(u, compact)
			}, anyui.Padding(1))
		case pageServer:
			d.drawServer(u, compact)
		}
	})
}

func (d *desktop) drawSidebar(u *anyui.UI) {
	tr := d.tr()
	topTabs := d.sidebarTopNavEntries()
	errCount := d.events.errorCount()

	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		c.FillRect(area, uiPalette.BgSidebar)
		c.FillRect(anyui.Rect{X: area.X + area.W - 1, Y: area.Y, W: 1, H: area.H}, uiPalette.BorderSubtle)
		box := dpRectFromPx(u, area)
		if box.W > 1 {
			box.W--
		}
		u.LayoutRect(box, func() {
			u.PaddingXY(10, 14, func() {
				u.DockBottom(10, 96, func() {
					u.Column(4, func() {
						for _, tab := range topTabs {
							selected := d.page == tab.page || (d.page == pageServer && ((d.serverReturn == pageSettings && tab.page == pageSettings) || (d.serverReturn != pageSettings && tab.page == pageDashboard)))
							showDot := (tab.page == pageRouting && d.routingDirty) || (tab.page == pageSettings && d.serverDirty)
							if d.drawSidebarNavItem(u, tab.id, tab.icon, tab.label, showDot, 0, selected) {
								d.setPage(tab.page)
							}
						}
					})
				}, func() {
					u.Column(6, func() {
						if d.drawSidebarNavItem(u, "nav-logs", svgLog, tr.NavLogs, false, errCount, d.page == pageLogs) {
							d.setPage(pageLogs)
						}
						d.drawSidebarServerFooter(u, tr)
					})
				})
			})
		})
	}, anyui.FillWidth(), anyui.FillHeight())
}

func (d *desktop) drawSidebarNavItem(u *anyui.UI, id, iconSVG, label string, showDirtyDot bool, errCount int, active bool) bool {
	clicked := false
	const h anyui.Dp = 36
	bg := transparentColor
	hoverBg := uiPalette.BgSecondary
	iconCol := uiPalette.TextMuted
	textCol := uiPalette.TextSecondary
	if active {
		bg = uiPalette.BgInteractive
		hoverBg = uiPalette.BgInteractive
		iconCol = uiPalette.Accent
		textCol = uiPalette.TextPrimary
	}
	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		box := dpRectFromPx(u, area)
		u.LayoutRect(box, func() {
			if u.Button(id, "",
				anyui.FillWidth(), anyui.Height(h), anyui.Radius(radiusSM), anyui.Padding(0),
				anyui.Bg(bg), anyui.HoverBg(hoverBg),
				anyui.BorderColor(transparentColor), anyui.HoverBorderColor(transparentColor),
				anyui.FocusBorderColor(transparentColor)) {
				clicked = true
				u.SetFocus("")
			}
		})
		icSz := u.Scale(15).Int()
		icX := area.X + u.Scale(11).Int()
		icY := area.Y + (area.H-icSz)/2
		c.DrawSVG(iconSVG, icX, icY, icSz, iconCol)

		rightReserve := 10
		if errCount > 0 {
			rightReserve = 30
		} else if showDirtyDot {
			rightReserve = 20
		}
		lblBox := anyui.Rect{
			X: box.X + 34,
			Y: box.Y,
			W: max(box.W-34-rightReserve, 20),
			H: box.H,
		}
		u.LayoutRect(lblBox, func() {
			u.RowCentered(0, h, func() {
				opts := []anyui.Option{anyui.FontSize(fontBody), anyui.TextColor(textCol), anyui.Ellipsis()}
				if active {
					opts = append(opts, anyui.Bold())
				}
				u.Label(label, opts...)
			})
		})

		if errCount > 0 {
			badgeBox := anyui.Rect{X: box.X + box.W - 28, Y: box.Y, W: 22, H: box.H}
			u.LayoutRect(badgeBox, func() {
				u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, 0, h, func() {
					u.Badge(strconv.Itoa(errCount), anyui.FontSize(10), anyui.Bold(),
						anyui.Bg(uiPalette.StatusDangerBg), anyui.TextColor(uiPalette.StatusDangerText),
						anyui.Radius(radiusXS), anyui.Padding(5))
				})
			})
		} else if showDirtyDot {
			r := u.ScaleF(3)
			cx := float32(area.X+area.W) - u.ScaleF(12)
			cy := float32(area.Y) + float32(area.H)/2
			c.FillCircle(cx, cy, r, uiPalette.StatusWarning)
		}
	}, anyui.FillWidth(), anyui.Height(h))
	return clicked
}

func (d *desktop) drawSidebarServerFooter(u *anyui.UI, tr *uiStrings) {
	dot, _, _, _, _ := statusVisuals(d.state.Phase, d.state.Task, d.state.Issue)
	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		box := dpRectFromPx(u, area)
		u.LayoutRect(box, func() {
			if u.Button("current-server", "",
				anyui.FillWidth(), anyui.Height(54), anyui.Radius(radiusSM), anyui.Padding(0),
				anyui.Bg(uiPalette.BgSecondary), anyui.HoverBg(uiPalette.BgInteractive),
				anyui.BorderColor(uiPalette.BorderSubtle), anyui.HoverBorderColor(uiPalette.Border),
				anyui.FocusBorderColor(uiPalette.BorderSubtle)) {
				u.SetFocus("")
				d.serverReturn = d.page
				d.setPage(pageServer)
			}
		})

		// Crisp status dot + endpoint + mode (no repeated status word)
		dotR := u.ScaleF(3.2)
		dotCX := float32(area.X) + u.ScaleF(14)
		dotCY := float32(area.Y) + u.ScaleF(18)
		c.FillCircle(dotCX, dotCY, dotR, dot)

		chevSz := u.Scale(12).Int()
		c.DrawSVG(svgChevronRight, area.X+area.W-u.Scale(18).Int(), area.Y+(area.H-chevSz)/2, chevSz, uiPalette.TextMuted)

		textBox := anyui.Rect{X: box.X + 24, Y: box.Y + 9, W: max(box.W-46, 20), H: 36}
		title := d.activeProfileLabel()
		sub := d.endpoint()
		if title == sub {
			sub = d.connectionModeLabel()
		}
		u.LayoutRect(textBox, func() {
			u.Column(3, func() {
				u.Label(title, anyui.FontSize(fontCaption), anyui.Bold(),
					anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.Ellipsis())
				u.Label(sub, anyui.FontSize(fontMicro), anyui.Mono(),
					anyui.TextColor(uiPalette.TextMuted), anyui.FillWidth(), anyui.Ellipsis())
			})
		})
		d.serverContextMenu(u, box)
		u.Tooltip(tr.CtxServerOpts, box)
	}, anyui.FillWidth(), anyui.Height(54))
}

func (d *desktop) drawCompactNav(u *anyui.UI) {
	tabs := d.navEntries()
	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		c.FillRect(area, uiPalette.BgSidebar)
		c.FillRect(anyui.Rect{X: area.X, Y: area.Y, W: area.W, H: 1}, uiPalette.BorderSubtle)
		box := dpRectFromPx(u, area)
		u.LayoutRect(box, func() {
			u.PaddingXY(8, 4, func() {
				items := make([]anyui.FlexItem, 0, len(tabs))
				for _, tab := range tabs {
					tab := tab
					items = append(items, anyui.FlexItem{Weight: 1, Fn: func() {
						selected := d.page == tab.page
						if d.drawCompactNavTab(u, tab.id, tab.icon, tab.compactLabel, selected) {
							d.setPage(tab.page)
						}
					}})
				}
				u.RowFlex(4, bottomNavHeight-8, items...)
			})
		})
	}, anyui.FillWidth(), anyui.Height(bottomNavHeight))
}

func (d *desktop) drawCompactNavTab(u *anyui.UI, id, iconSVG, label string, active bool) bool {
	clicked := false
	h := bottomNavHeight - 8
	bg := transparentColor
	hoverBg := uiPalette.BgSecondary
	icCol := uiPalette.TextMuted
	textCol := uiPalette.TextSecondary
	if active {
		bg = uiPalette.BgInteractive
		hoverBg = uiPalette.BgInteractive
		icCol = uiPalette.Accent
		textCol = uiPalette.TextPrimary
	}
	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		box := dpRectFromPx(u, area)
		u.LayoutRect(box, func() {
			if u.Button(id, "",
				anyui.FillWidth(), anyui.Height(h), anyui.Radius(radiusSM), anyui.Padding(0),
				anyui.Bg(bg), anyui.HoverBg(hoverBg),
				anyui.BorderColor(transparentColor), anyui.HoverBorderColor(transparentColor),
				anyui.FocusBorderColor(transparentColor)) {
				clicked = true
				u.SetFocus("")
			}
		})
		icSz := u.Scale(15).Int()
		c.DrawSVG(iconSVG, area.X+(area.W-icSz)/2, area.Y+u.Scale(6).Int(), icSz, icCol)

		lblBox := anyui.Rect{X: box.X + 2, Y: box.Y + 24, W: max(box.W-4, 16), H: 16}
		u.LayoutRect(lblBox, func() {
			opts := []anyui.Option{anyui.FontSize(10), anyui.TextColor(textCol), anyui.FillWidth(), anyui.TextAlignCenter(), anyui.Ellipsis()}
			if active {
				opts = append(opts, anyui.Bold())
			}
			u.Label(label, opts...)
		})
	}, anyui.FillWidth(), anyui.Height(h))
	return clicked
}

// drawConnection renders the redesigned centerpiece connection stage with a
// tactile power orb, single unambiguous status lockup, contextual alert strip,
// and one unified bottom info bar.
func (d *desktop) drawConnection(u *anyui.UI, compact bool) {
	tr := d.tr()
	if compact {
		u.ScrollView("connection", func() {
			u.PaddingXY(14, 14, func() {
				u.Column(spaceMD, func() {
					d.drawConnectionStage(u, true)
					d.drawConnectionCallout(u)
					d.drawCompactInfoCard(u, tr)
					d.drawCompactServerRow(u, tr)
				})
			})
		}, anyui.Padding(1))
		return
	}

	u.DockBottom(0, 82, func() {
		if d.hasConnectionCallout() {
			calloutH := d.estimateConnectionCalloutsHeight(anyui.Dp(u.CurrentArea().W) - 48)
			u.DockBottom(0, calloutH+8, func() {
				d.drawConnectionStage(u, false)
			}, func() {
				u.PaddingXY(24, 4, func() {
					u.Column(spaceSM, func() {
						d.drawConnectionCallout(u)
					})
				})
			})
			return
		}
		d.drawConnectionStage(u, false)
	}, func() {
		u.PaddingXY(24, 9, func() {
			d.drawBottomInfoStrip(u, tr)
		})
	})
}

func (d *desktop) estimateConnectionCalloutsHeight(availW anyui.Dp) anyui.Dp {
	var total anyui.Dp
	add := func(title, msg string, dismiss bool) {
		if strings.TrimSpace(msg) == "" {
			return
		}
		if total > 0 {
			total += spaceSM
		}
		w := availW - 48
		if dismiss {
			w -= 24
		}
		total += estimateCalloutHeight(title, msg, w) + 20
	}
	if d.firewallHint != "" {
		add(d.tr().FirewallHintTitle, d.firewallHint, true)
	}
	if d.view.CertExpiringSoon && d.view.CertNotAfter != "" {
		add(d.tr().ServerTitle, fmt.Sprintf(d.tr().CertExpiringFmt, d.view.CertNotAfter), false)
	}
	if d.message != "" {
		add("", localizeBackendMessage(d.lang(), d.message), true)
	} else if d.state.Message != "" && (d.state.Phase == "error" || d.state.Issue) {
		add("", localizeBackendMessage(d.lang(), d.state.Message), false)
	}
	if total < 38 {
		total = 38
	}
	return total
}

func (d *desktop) drawConnectionStage(u *anyui.UI, compact bool) {
	tr := d.tr()
	state := d.state
	readyTarget := float32(0)
	if state.Phase == "ready" {
		readyTarget = 1
	}
	readyAnim := d.motion.float("conn-ready", readyTarget, 0.20)
	_, _, _, _, busy := statusVisuals(state.Phase, state.Task, state.Issue)
	pulse := d.motion.pulse(busy, 0.9)

	disabled := !state.CanStop && (state.Phase == "stopping" || state.Task != "")

	// Build a minimal, uncluttered metadata line beneath the status title
	// (no ip:port, no traffic counters, no connection timestamp on Home).
	customName := strings.TrimSpace(d.view.ActiveProfileName)
	if customName == d.endpoint() {
		customName = ""
	}
	meta := customName
	lang := d.lang()
	switch {
	case state.Phase == "ready":
		var parts []string
		if customName != "" {
			parts = append(parts, customName)
		}
		if !d.connectedAt.IsZero() {
			parts = append(parts, formatDuration(d.now().Sub(d.connectedAt)))
		}
		if hs := formatHealthSummary(state.Health); hs != "" {
			parts = append(parts, hs)
		}
		meta = strings.Join(parts, "  ·  ")
	case state.Phase == "starting" || state.Phase == "stopping" || state.Task != "":
		if state.Message != "" {
			meta = localizeBackendMessage(lang, state.Message)
		}
	case state.Phase == "error":
		meta = tr.PhaseErrorHint
	}

	actionHint := tr.Connect
	if state.CanStop {
		actionHint = tr.Disconnect
	} else if state.Phase == "stopping" {
		actionHint = tr.DisconnectingBtn
	} else if state.Task == "download" {
		actionHint = tr.DownloadingBtn
	}

	orbDp := anyui.Dp(108)
	stageOpts := []anyui.Option{anyui.FillWidth(), anyui.FillHeight()}
	if compact {
		orbDp = 96
		stageOpts = []anyui.Option{anyui.FillWidth(), anyui.Height(252)}
	}

	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		box := dpRectFromPx(u, area)
		orbSz := u.Scale(orbDp).Int()
		// Mathematically center the entire lockup (orb + 18dp gap + text/buttons) inside area.H
		lockupExtra := anyui.Dp(92)
		if meta != "" {
			lockupExtra = 108
		}
		lockupH := orbSz + u.Scale(lockupExtra).Int()
		topY := area.Y + max((area.H-lockupH)/2, u.Scale(14).Int())
		orbCX := area.X + area.W/2
		orbCY := topY + orbSz/2

		// Atmospheric ambient glow centered behind the power orb, clamped strictly
		// inside the available stage canvas so its perimeter never clips flat.
		glowCol := lerpColor(uiPalette.Accent.WithAlpha(20), uiPalette.StatusSuccess.WithAlpha(44), readyAnim)
		if state.Phase == "error" {
			glowCol = uiPalette.StatusDanger.WithAlpha(36)
		} else if busy || (state.Phase == "ready" && (state.HealthWarning != "" || state.Health.degraded())) {
			glowCol = uiPalette.StatusWarning.WithAlpha(34)
		}
		distTop := orbCY - area.Y
		distBot := area.Y + area.H - orbCY
		distSide := min(orbCX-area.X, area.X+area.W-orbCX)
		maxR := min(distTop, min(distBot, distSide)) - u.Scale(6).Int()
		glowR := min(u.Scale(154).Int(), maxR)
		if glowR > orbSz/2 {
			glowRect := anyui.Rect{X: orbCX - glowR, Y: orbCY - glowR, W: glowR * 2, H: glowR * 2}
			c.FillRadialGradient(glowRect, anyui.CornerRadii{}, anyui.RadialGradient{
				CenterX: 0.5,
				CenterY: 0.5,
				Radius:  0.5,
				Stops: []anyui.GradientStop{
					{Pos: 0.0, Color: glowCol},
					{Pos: 0.38, Color: glowCol.WithAlpha(uint8(int(glowCol.A) * 42 / 100))},
					{Pos: 0.70, Color: glowCol.WithAlpha(uint8(int(glowCol.A) * 12 / 100))},
					{Pos: 0.94, Color: transparentColor},
					{Pos: 1.0, Color: transparentColor},
				},
			})
		}

		// Orb rect & hover state
		orbRectPx := anyui.Rect{X: orbCX - orbSz/2, Y: orbCY - orbSz/2, W: orbSz, H: orbSz}
		orbRectDp := dpRectFromPx(u, orbRectPx)
		mx, my := u.MousePosPx()
		hovered := !disabled && !d.hasModalOpen() && !u.HasActiveOverlays() && orbRectPx.Contains(mx.Int(), my.Int())
		hoverAnim := d.motion.float("orb-hover", boolFloat(hovered), 0.14)

		// Soft outer elevation shadow + concentric outer ring
		shadowCol := lerpColor(anyui.RGBA(0, 0, 0, 110), uiPalette.StatusSuccess.WithAlpha(58), readyAnim)
		if state.Phase == "error" {
			shadowCol = uiPalette.StatusDanger.WithAlpha(48)
		}
		c.DrawBoxShadowOuter(orbRectPx, anyui.BoxShadow{
			OffsetY: u.ScaleF(6),
			Blur:    u.ScaleF(22),
			Spread:  u.ScaleF(2),
			Color:   shadowCol,
			Radii:   anyui.UniformRadii(float32(orbSz) / 2),
		})

		// Subtle breathing outer ring when busy, or crisp halo ring when ready/hover.
		ringPad := u.Scale(10).Int()
		if busy {
			ringPad = u.Scale(8).Int() + int(pulse*float32(u.Scale(14).Int()))
		}
		outerRing := anyui.Rect{
			X: orbRectPx.X - ringPad, Y: orbRectPx.Y - ringPad,
			W: orbRectPx.W + ringPad*2, H: orbRectPx.H + ringPad*2,
		}
		outerCol := lerpColor(uiPalette.Border.WithAlpha(110), uiPalette.StatusSuccess.WithAlpha(90), readyAnim)
		if state.Phase == "error" {
			outerCol = uiPalette.StatusDanger.WithAlpha(90)
		} else if busy {
			a := uint8(150 * (1.0 - pulse))
			outerCol = uiPalette.StatusWarning.WithAlpha(a)
		} else if hoverAnim > 0.01 {
			outerCol = lerpColor(outerCol, uiPalette.Accent.WithAlpha(135), hoverAnim*(1-readyAnim))
		}
		c.DrawRoundedBox(outerRing, float32(outerRing.W)/2, transparentColor, u.ScaleF(1.25), outerCol)

		// Core tactile power orb fill & border
		orbBgIdle := lerpColor(uiPalette.BgElevated, uiPalette.BgInteractiveHover, hoverAnim)
		orbBgReady := lerpColor(anyui.Hex(0x0D1E13), anyui.Hex(0x122A1B), hoverAnim)
		orbBg := lerpColor(orbBgIdle, orbBgReady, readyAnim)
		orbBorder := lerpColor(lerpColor(uiPalette.BorderHover, uiPalette.Accent, 0.25+0.45*hoverAnim), uiPalette.StatusSuccess, readyAnim)
		iconCol := lerpColor(uiPalette.TextPrimary, uiPalette.StatusSuccessText, readyAnim)
		if state.Phase == "error" {
			orbBg = lerpColor(uiPalette.StatusDangerBg, uiPalette.StatusDangerHover, hoverAnim)
			orbBorder = uiPalette.StatusDanger
			iconCol = uiPalette.StatusDangerText
		} else if busy || (state.Phase == "ready" && (state.HealthWarning != "" || state.Health.degraded())) {
			orbBg = uiPalette.StatusWarningBg
			orbBorder = uiPalette.StatusWarning
			iconCol = uiPalette.StatusWarningText
		}
		c.DrawRoundedBox(orbRectPx, float32(orbSz)/2, orbBg, u.ScaleF(1.8), orbBorder)

		// Invisible accessible button overlaid on the exact Orb rect (preserves "connect" ID & keyboard Enter).
		u.LayoutRect(orbRectDp, func() {
			if u.Button("connect", "",
				anyui.FillWidth(), anyui.Height(anyui.Dp(orbRectDp.H)),
				anyui.Radius(float32(orbRectDp.H)/2), anyui.Padding(0),
				anyui.Bg(transparentColor), anyui.HoverBg(transparentColor),
				anyui.BorderColor(transparentColor), anyui.HoverBorderColor(transparentColor),
				anyui.FocusBorderColor(transparentColor),
				anyui.Disabled(disabled)) {
				u.SetFocus("")
				d.toggleConnection()
			}
		})
		u.Tooltip(actionHint, orbRectDp)

		// Crisp centered icon inside the Orb
		icSz := u.Scale(30).Int()
		icSVG := svgPower
		if state.Phase == "error" {
			icSVG = svgAlert
		}
		c.DrawSVG(icSVG, orbCX-icSz/2, orbCY-icSz/2, icSz, iconCol)

		// Status title + single metadata line + optional compact pill directly below orb
		textTopDp := int(u.PxToDp(anyui.Px(orbRectPx.Y+orbRectPx.H))) + 18
		textArea := anyui.Rect{X: box.X + 12, Y: textTopDp, W: max(box.W-24, 120), H: max(box.Y+box.H-textTopDp, 80)}
		u.LayoutRect(textArea, func() {
			u.ColumnCentered(6, func() {
				titleCol := uiPalette.TextPrimary
				if state.Phase == "error" {
					titleCol = uiPalette.StatusDangerText
				}
				u.Label(d.phaseLabel(), anyui.FontSize(22), anyui.Bold(),
					anyui.TextColor(titleCol), anyui.FillWidth(), anyui.TextAlignCenter())

				if meta != "" {
					u.Label(meta, anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextSecondary),
						anyui.FillWidth(), anyui.TextAlignCenter(), anyui.Ellipsis())
				}

				u.Spacer(6)
				if state.Phase == "ready" {
					canCheck := state.Task == ""
					checkLabel := tr.QuickCheck
					if state.Task == "check" {
						checkLabel = tr.Checking
					}
					u.RowWith(anyui.AlignCenter, anyui.JustifyCenter, spaceSM, 32, func() {
						if uiButton(u, "disconnect-action", tr.Disconnect, btnSecondary, disabled,
							anyui.Height(30), anyui.FontSize(fontCaption), anyui.Padding(14), anyui.Radius(15)) {
							d.toggleConnection()
						}
						if uiButton(u, "quick-check", checkLabel, btnGhost, !canCheck,
							anyui.Height(30), anyui.FontSize(fontCaption), anyui.Padding(12), anyui.Radius(15),
							anyui.Icon(svgActivity)) {
							d.perform(d.controller.check)
						}
					})
				} else if !busy {
					u.RowWith(anyui.AlignCenter, anyui.JustifyCenter, 0, 32, func() {
						if uiButton(u, "connect-action", tr.Connect, btnPrimary, disabled,
							anyui.Height(32), anyui.FontSize(fontCaption), anyui.Padding(20), anyui.Radius(16)) {
							d.toggleConnection()
						}
					})
				} else if d.windowIsVisible() {
					u.RowWith(anyui.AlignCenter, anyui.JustifyCenter, spaceSM, 24, func() {
						u.Spinner("hero-busy", 15, anyui.TextColor(uiPalette.StatusWarning))
					})
				}
			})
		})
	}, stageOpts...)
}

func boolFloat(v bool) float32 {
	if v {
		return 1
	}
	return 0
}

func (d *desktop) hasConnectionCallout() bool {
	if d.firewallHint != "" || (d.view.CertExpiringSoon && d.view.CertNotAfter != "") || d.message != "" {
		return true
	}
	state := d.state
	if state.Message == "" {
		return false
	}
	return state.Phase == "error" || state.Issue
}

func calloutKindForState(state dashboard) calloutKind {
	switch state.MessageKind {
	case msgKindError:
		return calloutError
	case msgKindWarning:
		return calloutWarning
	case msgKindSuccess:
		return calloutSuccess
	case msgKindInfo:
		return calloutInfo
	}
	if state.Phase == "error" {
		return calloutError
	}
	if state.Issue {
		return calloutWarning
	}
	return calloutInfo
}

func (d *desktop) drawConnectionCallout(u *anyui.UI) {
	tr := d.tr()
	state := d.state
	if d.firewallHint != "" {
		if uiCallout(u, calloutWarning, tr.FirewallHintTitle, d.firewallHint, "dismiss-fw-hint") {
			d.firewallHint = ""
		}
	}
	if d.view.CertExpiringSoon && d.view.CertNotAfter != "" {
		uiCallout(u, calloutWarning, tr.ServerTitle, fmt.Sprintf(tr.CertExpiringFmt, d.view.CertNotAfter), "")
	}
	if d.message != "" {
		kind := calloutInfo
		if d.messageIsErr {
			kind = calloutError
		}
		if uiCallout(u, kind, "", localizeBackendMessage(d.lang(), d.message), "dismiss-msg") {
			d.message = ""
			d.messageIsErr = false
		}
		return
	}
	if state.Message == "" {
		return
	}
	localized := localizeBackendMessage(d.lang(), state.Message)
	switch {
	case state.Phase == "error":
		uiCallout(u, calloutError, "", localized, "")
	case state.Issue:
		uiCallout(u, calloutWarning, "", localized, "")
	}
}

// drawBottomInfoStrip renders ONE unified, razor-aligned 3-column bottom bar
// (Routing summary | HTTP proxy | SOCKS5 proxy) with crisp vertical hairlines.
func (d *desktop) drawBottomInfoStrip(u *anyui.UI, tr *uiStrings) {
	active := d.state.HTTPProxy != "" && d.state.SOCKSProxy != ""
	httpAddr := "127.0.0.1:" + strconv.Itoa(d.draft.HTTPPort)
	socksAddr := "127.0.0.1:" + strconv.Itoa(d.draft.SOCKSPort)
	if active {
		httpAddr = d.state.HTTPProxy
		socksAddr = d.state.SOCKSProxy
	}
	dnsCount := d.dns.totalDomains()
	proxyCount := d.proxy.totalDomains()

	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		c.DrawRoundedBox(area, u.ScaleF(radiusMD), uiPalette.BgSecondary, 1, uiPalette.Border)
		div1X := area.X + area.W/3
		div2X := area.X + (area.W*2)/3
		padY := u.Scale(12).Int()
		c.FillRect(anyui.Rect{X: div1X, Y: area.Y + padY, W: 1, H: area.H - padY*2}, uiPalette.BorderSubtle)
		c.FillRect(anyui.Rect{X: div2X, Y: area.Y + padY, W: 1, H: area.H - padY*2}, uiPalette.BorderSubtle)

		box := dpRectFromPx(u, area)
		colW := box.W / 3
		col1 := anyui.Rect{X: box.X, Y: box.Y, W: colW, H: box.H}
		col2 := anyui.Rect{X: box.X + colW, Y: box.Y, W: colW, H: box.H}
		col3 := anyui.Rect{X: box.X + colW*2, Y: box.Y, W: box.W - colW*2, H: box.H}

		// Column 1: Routing quick jump
		u.LayoutRect(col1, func() {
			if u.Button("dash-routing", "",
				anyui.FillWidth(), anyui.Height(anyui.Dp(col1.H)), anyui.Radius(radiusMD), anyui.Padding(0),
				anyui.Bg(transparentColor), anyui.HoverBg(uiPalette.BgInteractive.WithAlpha(120)),
				anyui.BorderColor(transparentColor), anyui.HoverBorderColor(transparentColor),
				anyui.FocusBorderColor(transparentColor)) {
				u.SetFocus("")
				d.setPage(pageRouting)
			}
		})
		u.LayoutRect(anyui.Rect{X: col1.X + 14, Y: col1.Y + 12, W: max(col1.W-26, 20), H: 40}, func() {
			u.Column(4, func() {
				u.Label(tr.NavRouting, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextMuted), anyui.FillWidth(), anyui.Ellipsis())
				u.Label(fmt.Sprintf("%d DNS · %d Proxy", dnsCount, proxyCount),
					anyui.FontSize(fontCaption), anyui.Mono(), anyui.Bold(),
					anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.Ellipsis())
			})
		})

		// Column 2: HTTP proxy
		d.drawStripProxyCell(u, col2, "http", "HTTP", httpAddr, "http://"+httpAddr, active, tr)

		// Column 3: SOCKS5 proxy
		d.drawStripProxyCell(u, col3, "socks", "SOCKS5", socksAddr, "socks5://"+socksAddr, active, tr)
	}, anyui.FillWidth(), anyui.Height(64))
}

func (d *desktop) drawStripProxyCell(u *anyui.UI, rect anyui.Rect, id, label, displayAddr, copyAddr string, active bool, tr *uiStrings) {
	valCol := uiPalette.TextMuted
	if active {
		valCol = uiPalette.TextPrimary
	}
	u.LayoutRect(anyui.Rect{X: rect.X + 14, Y: rect.Y + 12, W: max(rect.W-24, 20), H: 40}, func() {
		if active {
			u.RowFlex(spaceXS, 40,
				anyui.FlexItem{Weight: 1, Fn: func() {
					u.Column(4, func() {
						u.Label(label, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextMuted), anyui.Ellipsis())
						u.Label(displayAddr, anyui.FontSize(fontCaption), anyui.Mono(),
							anyui.TextColor(valCol), anyui.FillWidth(), anyui.Ellipsis())
					})
				}},
				anyui.FlexItem{FixedDp: 28, Fn: func() {
					u.PaddingXY(0, 6, func() {
						if uiIconButton(u, "copy-"+id, svgCopy, 28, true, false) {
							d.copyText(u, copyAddr, tr.CopiedAddress, tr.ClipboardError)
						}
						u.Tooltip(tr.Copy, u.CurrentArea())
					})
				}},
			)
		} else {
			u.Column(4, func() {
				u.Label(label, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextMuted), anyui.Ellipsis())
				u.Label(displayAddr, anyui.FontSize(fontCaption), anyui.Mono(),
					anyui.TextColor(valCol), anyui.FillWidth(), anyui.Ellipsis())
			})
		}
	})
	if active {
		u.ContextMenu("ctx-proxy-"+id, rect, []anyui.ContextMenuItem{
			{Label: tr.CtxCopyProxy, OnClick: func() { d.copyText(u, copyAddr, tr.CopiedAddress, tr.ClipboardError) }},
		})
	}
}

func (d *desktop) drawCompactInfoCard(u *anyui.UI, tr *uiStrings) {
	active := d.state.HTTPProxy != "" && d.state.SOCKSProxy != ""
	httpAddr := "127.0.0.1:" + strconv.Itoa(d.draft.HTTPPort)
	socksAddr := "127.0.0.1:" + strconv.Itoa(d.draft.SOCKSPort)
	if active {
		httpAddr = d.state.HTTPProxy
		socksAddr = d.state.SOCKSProxy
	}
	uiGroupSection(u, "", func() {
		u.Column(0, func() {
			u.PaddingXY(14, 10, func() {
				u.RowFlex(spaceSM, 28,
					anyui.FlexItem{Weight: 1, Fn: func() {
						u.RowCentered(0, 28, func() {
							u.Label(fmt.Sprintf("%d DNS · %d Proxy", d.dns.totalDomains(), d.proxy.totalDomains()),
								anyui.FontSize(fontCaption), anyui.Mono(), anyui.TextColor(uiPalette.TextPrimary), anyui.Ellipsis())
						})
					}},
					anyui.FlexItem{FixedDp: 86, Fn: func() {
						if uiButton(u, "dash-routing", tr.NavRoutingCompact, btnGhost, false,
							anyui.FillWidth(), anyui.Height(28), anyui.FontSize(fontCaption), anyui.Padding(6)) {
							d.setPage(pageRouting)
						}
					}},
				)
			})
			uiInsetDivider(u)
			d.drawCompactProxyRow(u, "http", "HTTP", httpAddr, "http://"+httpAddr, active, tr)
			uiInsetDivider(u)
			d.drawCompactProxyRow(u, "socks", "SOCKS5", socksAddr, "socks5://"+socksAddr, active, tr)
		})
	})
}

func (d *desktop) drawCompactProxyRow(u *anyui.UI, id, label, displayAddr, copyAddr string, active bool, tr *uiStrings) {
	valCol := uiPalette.TextMuted
	if active {
		valCol = uiPalette.TextPrimary
	}
	u.PaddingXY(14, 8, func() {
		u.RowFlex(spaceSM, 28,
			anyui.FlexItem{FixedDp: 56, Fn: func() {
				u.RowCentered(0, 28, func() {
					u.Label(label, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextMuted))
				})
			}},
			anyui.FlexItem{Weight: 1, Fn: func() {
				u.RowCentered(0, 28, func() {
					u.Label(displayAddr, anyui.FontSize(fontCaption), anyui.Mono(), anyui.TextColor(valCol), anyui.Ellipsis())
				})
			}},
			anyui.FlexItem{FixedDp: 28, Fn: func() {
				if uiIconButton(u, "copy-"+id, svgCopy, 28, true, !active) {
					d.copyText(u, copyAddr, tr.CopiedAddress, tr.ClipboardError)
				}
			}},
		)
	})
}

func (d *desktop) drawCompactServerRow(u *anyui.UI, tr *uiStrings) {
	u.CanvasView(func(_ *anyui.Canvas, area anyui.Rect) {
		box := dpRectFromPx(u, area)
		u.LayoutRect(box, func() {
			uiCard(u, func() {
				u.RowFlex(spaceSM, 34,
					anyui.FlexItem{Weight: 1, Fn: func() {
						u.Column(2, func() {
							title := strings.TrimSpace(d.view.ActiveProfileName)
							if title == "" {
								title = d.endpoint()
							}
							if title == "" {
								title = tr.Server
							}
							u.Label(title, anyui.FontSize(fontCaption), anyui.Bold(),
								anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.Ellipsis())
							u.Label(d.connectionModeLabel(), anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextMuted))
						})
					}},
					anyui.FlexItem{FixedDp: 96, Fn: func() {
						if uiButton(u, "current-server", tr.Server, btnSecondary, false,
							anyui.FillWidth(), anyui.Height(30), anyui.FontSize(fontCaption), anyui.Padding(8)) {
							d.serverReturn = pageDashboard
							d.setPage(pageServer)
						}
					}},
				)
			}, anyui.Padding(10), anyui.BorderColor(uiPalette.Border))
		})
		d.serverContextMenu(u, box)
	}, anyui.FillWidth(), anyui.Height(56))
}

func (d *desktop) serverContextMenu(u *anyui.UI, anchor anyui.Rect) {
	tr := d.tr()
	u.ContextMenu("ctx-server", anchor, []anyui.ContextMenuItem{
		{Label: tr.CtxCopyServer, OnClick: func() {
			d.copyText(u, d.endpoint(), tr.CopiedServer, tr.ClipboardError)
		}},
		{Label: tr.CtxServerOpts, OnClick: func() {
			d.serverReturn = d.page
			d.setPage(pageServer)
		}},
		{Separator: true},
		{Label: tr.CtxToggleConn, Disabled: !d.state.CanStop && (d.state.Phase == "stopping" || d.state.Task != ""), OnClick: func() {
			d.toggleConnection()
		}},
	})
}

func (d *desktop) drawSettings(u *anyui.UI, compact bool) {
	tr := d.tr()
	u.Column(spaceXL, func() {
		u.Label(tr.SettingsTitle, anyui.FontSize(fontDisplay), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary))
		d.drawApplicationUpdate(u)

		// Connection group
		uiGroupSection(u, tr.SectionConnection, func() {
			u.Column(0, func() {
				serverSub := d.activeProfileLabel()
				if serverSub != d.endpoint() {
					serverSub += "  ·  " + d.endpoint()
				} else {
					serverSub += "  ·  " + d.connectionModeLabel()
				}
				if uiGroupedActionRow(u, "settings-server", tr.ServerSettingsTitle,
					serverSub, tr.ConfigureServer, "", btnSecondary, false) {
					d.serverReturn = pageSettings
					d.setPage(pageServer)
				}
				if d.view.CanShare || d.view.CanPrepareShare {
					uiInsetDivider(u)
					if !d.view.ExpiredOwner && uiGroupedActionRow(u, "share", tr.ShareConnection, tr.ShareConnectionDesc,
						tr.ShareConnectionBtn, "", btnSecondary, false) {
						d.shareReturn = pageSettings
						d.openSetup(pageShare)
					}
				}
				uiInsetDivider(u)
				checkBusy := d.state.Phase != "ready" || d.state.Task != ""
				checkLabel := tr.QuickCheck
				if d.state.Task == "check" {
					checkLabel = tr.Checking
				}
				if uiGroupedActionRow(u, "check", tr.CheckConnection, tr.CheckConnectionDesc,
					checkLabel, "", btnSecondary, checkBusy) {
					d.perform(d.controller.check)
				}
			})
		})

		if d.message != "" && d.messageIsErr {
			if uiCallout(u, calloutError, "", localizeBackendMessage(d.lang(), d.message), "dismiss-settings-msg") {
				d.message = ""
				d.messageIsErr = false
			}
		}

		// Application behavior group
		uiGroupSection(u, tr.SectionApplication, func() {
			u.Column(0, func() {
				prefs := &d.preferences
				if uiGroupedSettingRow(u, "startup", tr.StartupTitle, tr.StartupDesc, &prefs.Startup, d.view.TestClient, "") {
					d.savePreference(&prefs.Startup, func(enabled bool) error {
						return setStartup(enabled, d.profileOverride)
					})
				}
				uiInsetDivider(u)
				logging := prefs.RouteLogging
				if uiGroupedSettingRow(u, "route-logging", tr.LoggingTitle, tr.LoggingDesc, &logging, d.settingsLocked(), "") {
					if d.state.Phase == "ready" {
						d.confirmLoggingOpen = true
						d.pendingModalFocus = "modal-logging-cancel"
						d.pendingModalArmed = false
					} else {
						d.applyLogging(logging, false)
					}
				}
				uiInsetDivider(u)
				if uiGroupedSettingRow(u, "tray", tr.KeepInTrayTitle, tr.KeepInTrayDesc, &prefs.KeepInTray, false, "") {
					d.savePreference(&prefs.KeepInTray, func(enabled bool) error {
						if err := setKeepInTray(enabled); err != nil {
							return err
						}
						if d.tray != nil {
							d.tray.keepInTray.Store(enabled)
						}
						return nil
					})
				}
				uiInsetDivider(u)
				u.PaddingXY(14, 8, func() {
					rowH := settingsRowHeight(u, 124, tr.LanguageTitle, tr.LanguageDesc)
					u.RowFlex(spaceMD, rowH,
						anyui.FlexItem{Weight: 1, Fn: func() {
							u.RowCentered(0, rowH, func() {
								u.Column(2, func() {
									u.Label(tr.LanguageTitle, anyui.FontSize(fontBody), anyui.TextColor(uiPalette.TextPrimary))
									u.Label(tr.LanguageDesc, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextSecondary), anyui.FillWidth(), anyui.WordWrap())
								})
							})
						}},
						anyui.FlexItem{FixedDp: 124, Fn: func() {
							u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, 0, rowH, func() {
								selected := d.lang()
								langItems := []anyui.SelectItem{
									{Key: langRU, Label: "Русский"},
									{Key: langEN, Label: "English"},
								}
								if u.Select("app-language", langItems, &selected, anyui.Width(124), anyui.Height(30), anyui.Radius(radiusSM)) {
									u.SetFocus("")
									d.setLanguage(u, selected)
								}
							})
						}},
					)
				})
				if d.preferencesErr != "" {
					u.PaddingXY(14, 8, func() {
						uiCallout(u, calloutError, "", localizeBackendMessage(d.lang(), d.preferencesErr), "")
					})
				}
			})
		})

		// System & About group
		uiGroupSection(u, tr.SectionDiagnostics, func() {
			u.Column(0, func() {
				compText := tr.ComponentsMissing
				compCol := uiPalette.TextMuted
				if d.state.TUN {
					compText = tr.ComponentsReady
					compCol = uiPalette.StatusSuccess
				}
				u.PaddingXY(14, 10, func() {
					if compact || !d.state.TUN {
						u.Column(4, func() {
							u.Label(tr.ComponentsTitle, anyui.FontSize(fontBody), anyui.TextColor(uiPalette.TextPrimary))
							u.RowFlex(6, 18,
								anyui.FlexItem{FixedDp: 10, Fn: func() {
									u.CanvasView(func(c *anyui.Canvas, a anyui.Rect) {
										c.FillCircle(float32(a.X)+float32(a.W)/2, float32(a.Y)+float32(a.H)/2, u.ScaleF(3.2), compCol)
									}, anyui.Width(10), anyui.Height(18))
								}},
								anyui.FlexItem{Weight: 1, Fn: func() {
									u.Label(compText, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextSecondary),
										anyui.FillWidth(), anyui.WordWrap())
								}},
							)
						})
					} else {
						u.RowFlex(spaceSM, 24,
							anyui.FlexItem{Weight: 1, Fn: func() {
								u.RowCentered(0, 24, func() {
									u.Label(tr.ComponentsTitle, anyui.FontSize(fontBody), anyui.TextColor(uiPalette.TextPrimary))
								})
							}},
							anyui.FlexItem{FixedDp: 200, Fn: func() {
								u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, 0, 24, func() {
									u.StatusDot(compCol, compText, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextSecondary))
								})
							}},
						)
					}
				})
				if d.view.Path != "" {
					uiInsetDivider(u)
					u.PaddingXY(14, 8, func() {
						u.RowFlex(spaceSM, 36,
							anyui.FlexItem{Weight: 1, Fn: func() {
								u.RowCentered(0, 36, func() {
									u.Column(2, func() {
										u.Label(tr.ProfileFileTitle, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextMuted))
										u.Label(d.view.Path, anyui.FontSize(fontCaption), anyui.Mono(),
											anyui.TextColor(uiPalette.TextSecondary), anyui.FillWidth(), anyui.Ellipsis())
									})
								})
							}},
							anyui.FlexItem{FixedDp: 124, Fn: func() {
								u.PaddingXY(0, 3, func() {
									if uiButton(u, "open-profile-dir", tr.OpenFolder, btnSecondary, d.dialogOpen.Load(),
										anyui.FillWidth(), anyui.Height(30), anyui.FontSize(fontCaption), anyui.Padding(8)) {
										targetPath := d.view.Path
										originPage := d.page
										d.runDialogAsync(func() {
											if err := anyui.RevealInFileManager(targetPath); err != nil {
												errText := err.Error()
												d.dispatchUI(func() {
													if d.page == originPage {
														d.message = errText
														d.messageIsErr = true
													}
													d.showToast(localizeBackendMessage(d.lang(), errText), calloutError, 0)
												})
											}
										})
									}
								})
							}},
						)
					})
				}
				uiInsetDivider(u)
				u.PaddingXY(14, 10, func() {
					verText := "NetBridge " + appVersion
					if !compact && appCommit != "" && appCommit != "none" && appCommit != "unknown" {
						verText += " (" + appCommit + ")"
					}
					u.RowFlex(spaceSM, 34,
						anyui.FlexItem{Weight: 1, Fn: func() {
							u.RowCentered(0, 34, func() {
								u.Column(2, func() {
									u.Label(verText, anyui.FontSize(fontCaption), anyui.Mono(), anyui.TextColor(uiPalette.TextPrimary))
									u.Label(tr.AboutLicense, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextMuted), anyui.Ellipsis())
								})
							})
						}},
						anyui.FlexItem{FixedDp: 124, Fn: func() {
							u.PaddingXY(0, 2, func() {
								if uiButton(u, "quit", tr.QuitAppBtn, btnDanger, false,
									anyui.FillWidth(), anyui.Height(30), anyui.FontSize(fontCaption), anyui.Padding(8)) {
									d.requestQuit()
								}
							})
						}},
					)
				})
			})
		})
	})
}

func (d *desktop) drawServer(u *anyui.UI, compact bool) {
	tr := d.tr()
	u.DockTop(spaceMD, 36, func() {
		if compact {
			uiBackBar(u, "back", tr.Back, tr.ServerTitle, false, func() {
				if d.serverReturn != "" {
					d.setPage(d.serverReturn)
				} else {
					d.setPage(pageDashboard)
				}
			})
		} else {
			u.RowFlex(spaceSM, 34,
				anyui.FlexItem{FixedDp: 90, Fn: func() {
					if uiButton(u, "back", tr.Back, btnGhost, false,
						anyui.Icon(svgChevronLeft), anyui.Height(32), anyui.Padding(6), anyui.FontSize(fontBody)) {
						if d.serverReturn != "" {
							d.setPage(d.serverReturn)
						} else {
							d.setPage(pageDashboard)
						}
					}
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					u.RowCentered(8, 32, func() {
						u.Label(tr.ServerTitle, anyui.FontSize(fontHeading), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary))
						u.Label(d.connectionModeLabel(), anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextMuted))
					})
				}},
				anyui.FlexItem{FixedDp: 210, Fn: func() {
					u.RowFlex(4, 32,
						anyui.FlexItem{Weight: 1, Fn: func() {
							u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, 0, 32, func() {
								u.Label(d.endpoint(), anyui.FontSize(fontCaption), anyui.Mono(), anyui.TextColor(uiPalette.TextSecondary), anyui.Ellipsis())
							})
						}},
						anyui.FlexItem{FixedDp: 28, Fn: func() {
							u.RowCentered(0, 32, func() {
								if uiIconButton(u, "copy-endpoint", svgCopy, 28, true, false) {
									d.copyText(u, d.endpoint(), tr.CopiedServer, tr.ClipboardError)
								}
								u.Tooltip(tr.Copy, u.CurrentArea())
							})
						}},
					)
				}},
			)
		}
	}, func() {
		u.ScrollView("server", func() {
			u.Column(spaceXL, func() {
				if compact {
					uiCard(u, func() {
						u.RowFlex(spaceSM, 32,
							anyui.FlexItem{Weight: 1, Fn: func() {
								u.Column(2, func() {
									u.Label(d.activeProfileLabel(), anyui.FontSize(fontBody), anyui.Bold(),
										anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.Ellipsis())
									u.Label(d.endpoint(), anyui.FontSize(fontMicro), anyui.Mono(), anyui.TextColor(uiPalette.TextMuted))
								})
							}},
							anyui.FlexItem{FixedDp: 30, Fn: func() {
								if uiIconButton(u, "copy-endpoint", svgCopy, 30, true, false) {
									d.copyText(u, d.endpoint(), tr.CopiedServer, tr.ClipboardError)
								}
							}},
						)
					}, anyui.Padding(12), anyui.BorderColor(uiPalette.Border))
				}

				locked := d.settingsLocked()

				// Keys & Profiles management section
				d.drawProfilesSection(u, tr, locked, compact)

				uiGroupSection(u, tr.SectionTransport, func() {
					u.Column(0, func() {
						if d.draft.AccessID == "" {
							u.PaddingXY(14, 12, func() {
								u.Column(spaceSM, func() {
									if uiField(u, "doh", tr.DoHLabel, tr.DoHPlaceholder, &d.draft.DoH,
										anyui.Password(), anyui.PasswordToggle(), anyui.ReadOnly(locked)) {
										d.updateDraftDirty()
									}
									if uiField(u, "doh-ip", tr.DoHIPLabel, tr.DoHIPPlaceholder, &d.draft.DoHIP,
										anyui.Mono(), anyui.ReadOnly(locked)) {
										d.updateDraftDirty()
									}
								})
							})
							uiInsetDivider(u)
						}
						if uiGroupedSettingRow(u, "udp", tr.UDPLabel, tr.UDPDesc, &d.draft.UDPEnabled, locked, "") {
							d.updateDraftDirty()
						}
						uiInsetDivider(u)
						if uiGroupedSettingRow(u, "http3", tr.HTTP3Label, tr.HTTP3Desc, &d.draft.HTTP3Enabled,
							locked || !d.draft.UDPEnabled, tr.HTTP3DisabledTooltip) {
							d.updateDraftDirty()
						}
					})
				})

				capability := d.updateCopy("Self-Hosted · Один VPS, три сессии. Для выбранных доменов доступен IPv4.", "Self-Hosted · One VPS, three sessions. Selected domains use IPv4.")
				if d.draft.AccessID != "" && d.draft.BackupAccessID != "" && d.draft.BackupAccessID != d.draft.AccessID {
					capability = d.updateCopy("Self-Hosted · Выбор между двумя VPS по задержке. Оба могут получать трафик и DNS.", "Self-Hosted · Latency-based selection between two servers. Either may receive traffic and DNS.")
				}
				if d.draft.AccessID == "" {
					capability = d.updateCopy("Full VPS · В примере Naïve разрешены TCP 80, 443, 2053, 2083, 2087, 2096, 8443. UDP через VPS рассчитан на IPv4.", "Full VPS · Sample Naïve ports are TCP 80, 443, 2053, 2083, 2087, 2096, 8443. VPS UDP targets IPv4.")
					syncText := ""
					switch d.state.PolicySync {
					case "applied":
						syncText = fmt.Sprintf(d.updateCopy("Синхронизация политики: сохранено · опубликовано на VPS (v%d) · применено в TUN.", "Policy sync: saved · published to VPS (v%d) · applied in TUN."), d.state.PolicyVersion)
					case "published":
						syncText = fmt.Sprintf(d.updateCopy("Синхронизация политики: сохранено · опубликовано на VPS (v%d) · применится при подключении.", "Policy sync: saved · published to VPS (v%d) · applies on connect."), d.state.PolicyVersion)
					case "published_pending_apply":
						syncText = fmt.Sprintf(d.updateCopy("Синхронизация политики: опубликовано на VPS (v%d), но требуется переподключение TUN.", "Policy sync: published to VPS (v%d), TUN reconnect required."), d.state.PolicyVersion)
					case "saved_unpublished":
						syncText = d.updateCopy("Синхронизация политики: сохранено локально · не подтверждено на VPS (нажмите «Сохранить» для публикации).", "Policy sync: saved locally · not confirmed on VPS (click Save to publish).")
					}
					if syncText != "" {
						capability += "\n" + syncText
					}
				}
				u.Label(capability, anyui.WordWrap(), anyui.FillWidth(), anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextSecondary))
				uiGroupSection(u, d.updateCopy("Защита сети", "Network safeguards"), func() {
					for _, option := range []struct {
						id, title, hint string
						value           *bool
					}{
						{"keep-proxy", d.updateCopy("Сохранить системный прокси", "Keep system proxy"), d.updateCopy("Не отключать WinINet и PAC. Они могут менять маршрут.", "Keep WinINet and PAC active. They can affect routing."), &d.draft.KeepSystemProxy},
						{"lock-proxy", d.updateCopy("Закрыть локальные прокси", "Restrict local proxies"), d.updateCopy("HTTP и SOCKS доступны только внутренним проверкам. Прокси Antigravity отключён.", "Limit HTTP and SOCKS to internal checks. Disable Antigravity proxy."), &d.draft.LockLocalProxy},
						{"discord-domains", d.updateCopy("Discord только по доменам", "Discord domains only"), d.updateCopy("Не выбирать UDP по имени процесса. Голосовые соединения по IP могут пойти напрямую.", "Disable name-based UDP rules. Voice traffic to raw IPs may go direct."), &d.draft.DisableDiscordProcess},
						{"strict-selected", d.updateCopy("Строгий режим выбранных доменов", "Strict fail-closed for selected domains"), d.updateCopy("Блокировать прямой выход (включая нестандартные TCP-порты Full VPS) для выбранных доменов.", "Block direct fallback (including non-443 Full VPS TCP) for selected domains."), &d.draft.StrictSelected},
					} {
						if uiGroupedSettingRow(u, option.id, option.title, option.hint, option.value, locked, "") {
							d.updateDraftDirty()
						}
					}
					if d.draft.AccessID != "" && len(d.view.Profiles) >= 2 {
						uiInsetDivider(u)
						backupName := d.updateCopy("Не выбран", "None")
						for _, p := range d.view.Profiles {
							if p.ID == d.draft.BackupAccessID && p.ID != d.draft.AccessID {
								backupName = p.Name
								break
							}
						}
						if uiGroupedActionRow(u, "cycle-backup-vps",
							d.updateCopy("Второй VPS для выбора по задержке", "Second VPS for latency selection"),
							d.updateCopy("Трафик может идти на этот VPS даже при доступности основного · ", "Can receive traffic even when the primary is healthy · ")+backupName,
							d.updateCopy("Сменить", "Cycle"), "", btnSecondary, locked) {
							var candidates []string
							candidates = append(candidates, "")
							for _, p := range d.view.Profiles {
								if p.ID != d.draft.AccessID && p.Server != d.view.PresetHost {
									candidates = append(candidates, p.ID)
								}
							}
							idx := 0
							for i, cid := range candidates {
								if cid == d.draft.BackupAccessID {
									idx = (i + 1) % len(candidates)
									break
								}
							}
							d.draft.BackupAccessID = candidates[idx]
							d.updateDraftDirty()
						}
					}
				})
				d.drawSave(u, compact)

				// Management actions
				if d.view.CanShare || d.view.CanPrepareShare || d.view.ExpiredOwner {
					uiGroupSection(u, tr.SectionManagement, func() {
						u.Column(0, func() {
							if !d.view.ExpiredOwner && uiGroupedActionRow(u, "share", tr.ShareConnection, tr.ShareConnectionDesc,
								tr.ShareConnectionBtn, "", btnSecondary, locked) {
								d.shareReturn = pageServer
								d.openSetup(pageShare)
							}
							if (d.view.CanShare || d.view.ExpiredOwner) && d.draft.AccessID != "" {
								uiInsetDivider(u)
								if uiGroupedActionRow(u, "rotate-cert", tr.RotateCertBtn, tr.HostRotateCertSubtitle,
									tr.RotateShortBtn, "", btnSecondary, locked) {
									d.openSetup(pageRotateCert)
								}
							}
						})
					})
				}

				// Danger zone: compact horizontal button pair (or stacked in compact mode)
				u.Column(0, func() {
					u.PaddingXY(4, 0, func() {
						u.Label(tr.DangerZoneDesc, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextMuted), anyui.FillWidth(), anyui.WordWrap())
					})
					u.Spacer(10)
					hasVPSRemove := (d.view.CanShare || d.view.ExpiredOwner) && d.draft.AccessID != ""
					if hasVPSRemove && !compact {
						u.RowFlex(spaceSM, btnHeightMD,
							anyui.FlexItem{Weight: 1, Fn: func() {
								if uiButton(u, "remove", tr.CleanServerVPS, btnDanger, locked,
									anyui.FillWidth(), anyui.Height(btnHeightMD), anyui.FontSize(fontCaption), anyui.Icon(svgTrash)) {
									d.openSetup(pageRemove)
								}
							}},
							anyui.FlexItem{Weight: 1, Fn: func() {
								if uiButton(u, "delete-server", tr.DeleteServerFromApp, btnDanger, locked,
									anyui.FillWidth(), anyui.Height(btnHeightMD), anyui.FontSize(fontCaption), anyui.Icon(svgTrash)) {
									d.openSetup(pageDelete)
								}
							}},
						)
					} else {
						u.Column(spaceSM, func() {
							if hasVPSRemove {
								if uiButton(u, "remove", tr.CleanServerVPS, btnDanger, locked,
									anyui.FillWidth(), anyui.Height(btnHeightMD), anyui.FontSize(fontCaption), anyui.Icon(svgTrash)) {
									d.openSetup(pageRemove)
								}
							}
							if uiButton(u, "delete-server", tr.DeleteServerFromApp, btnDanger, locked,
								anyui.FillWidth(), anyui.Height(btnHeightMD), anyui.FontSize(fontCaption), anyui.Icon(svgTrash)) {
								d.openSetup(pageDelete)
							}
						})
					}
				})

				if d.view.CertNotAfter != "" {
					if d.view.CertExpiringSoon {
						uiCallout(u, calloutWarning, "", fmt.Sprintf(tr.CertExpiringFmt, d.view.CertNotAfter), "")
					} else {
						u.PaddingXY(4, 2, func() {
							u.StatusDot(uiPalette.StatusSuccess, fmt.Sprintf(tr.CertValidUntilFmt, d.view.CertNotAfter),
								anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextSecondary))
						})
					}
				}
			})
		}, anyui.Padding(1))
	})
}

func (d *desktop) drawProfilesSection(u *anyui.UI, tr *uiStrings, locked, compact bool) {
	u.Column(0, func() {
		if compact {
			u.PaddingXY(4, 0, func() {
				u.Label(tr.SectionProfiles, anyui.FontSize(fontCaption), anyui.Bold(), anyui.TextColor(uiPalette.TextMuted))
			})
			u.Spacer(8)
			u.RowFlex(spaceSM, 32,
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "add-key", tr.AddKeyBtn, btnPrimary, locked,
						anyui.FillWidth(), anyui.Height(30), anyui.FontSize(fontCaption), anyui.Icon(svgPlus), anyui.Padding(8)) {
						d.openSetup(pageKey)
						d.setup.returnPage = pageServer
					}
				}},
				anyui.FlexItem{FixedDp: 112, Fn: func() {
					if uiButton(u, "add-vps", tr.AddVPSBtn, btnSecondary, locked,
						anyui.FillWidth(), anyui.Height(30), anyui.FontSize(fontCaption), anyui.Icon(svgServer), anyui.Padding(8)) {
						d.openSetup(pageHost)
						d.setup.returnPage = pageServer
					}
				}},
			)
			u.Spacer(10)
		} else {
			u.RowFlex(spaceSM, 30,
				anyui.FlexItem{Weight: 1, Fn: func() {
					u.RowCentered(0, 30, func() {
						u.PaddingXY(4, 0, func() {
							u.Label(tr.SectionProfiles, anyui.FontSize(fontCaption), anyui.Bold(), anyui.TextColor(uiPalette.TextMuted))
						})
					})
				}},
				anyui.FlexItem{FixedDp: 108, Fn: func() {
					if uiButton(u, "add-vps", tr.AddVPSBtn, btnGhost, locked,
						anyui.FillWidth(), anyui.Height(28), anyui.FontSize(fontMicro), anyui.Icon(svgServer), anyui.Padding(6)) {
						d.openSetup(pageHost)
						d.setup.returnPage = pageServer
					}
				}},
				anyui.FlexItem{FixedDp: 138, Fn: func() {
					if uiButton(u, "add-key", tr.AddKeyBtn, btnPrimary, locked,
						anyui.FillWidth(), anyui.Height(28), anyui.FontSize(fontMicro), anyui.Icon(svgPlus), anyui.Padding(8)) {
						d.openSetup(pageKey)
						d.setup.returnPage = pageServer
					}
				}},
			)
			u.Spacer(10)
		}

		if len(d.view.Profiles) == 0 {
			return
		}
		u.Card(func() {
			u.Column(0, func() {
				lang := d.lang()
				now := d.now()
				for i, item := range d.view.Profiles {
					if i > 0 {
						uiInsetDivider(u)
					}
					item := item
					rx, tx := item.BytesRx, item.BytesTx
					lastConn := item.LastConnectedAt
					if item.Active {
						liveRx, liveTx := d.activeTrafficTotals()
						if liveRx > rx {
							rx = liveRx
						}
						if liveTx > tx {
							tx = liveTx
						}
						if d.state.ConnectedAt != "" {
							lastConn = d.state.ConnectedAt
						}
					}
					dotCol := uiPalette.BorderHover
					if item.Active && d.state.Phase == "ready" {
						dotCol = uiPalette.StatusSuccess
					} else if item.Active {
						dotCol = uiPalette.Accent
					}
					endpoint := net.JoinHostPort(item.Server, strconv.Itoa(item.Port))
					connInfo := tr.ProfileNeverConnected
					if ts := formatTimestampShort(lang, lastConn, now); ts != "" {
						if item.Active && d.state.Phase == "ready" {
							connInfo = fmt.Sprintf(tr.ProfileConnectedAtFmt, ts)
						} else {
							connInfo = fmt.Sprintf(tr.ProfileLastConnectedFmt, ts)
						}
					}
					trafficInfo := fmt.Sprintf(tr.ProfileTrafficFmt, formatBytes(lang, rx+tx), formatBytes(lang, rx), formatBytes(lang, tx))
					subLine := connInfo + "  ·  " + trafficInfo

					u.IDScope(item.ID, func() {
						u.PaddingXY(14, 10, func() {
							rowH := anyui.Dp(40)
							u.RowFlex(spaceSM, rowH,
								anyui.FlexItem{FixedDp: 14, Fn: func() {
									u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
										cx := float32(area.X) + float32(area.W)/2
										cy := float32(area.Y) + u.ScaleF(10)
										c.FillCircle(cx, cy, u.ScaleF(3.5), dotCol)
									}, anyui.Width(14), anyui.Height(rowH))
								}},
								anyui.FlexItem{Weight: 1, Fn: func() {
									u.Column(3, func() {
										if item.Name != endpoint && !compact {
											u.RowFlex(8, 18,
												anyui.FlexItem{Weight: 1, Fn: func() {
													u.Label(item.Name, anyui.FontSize(fontBody), anyui.Bold(),
														anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.Ellipsis())
												}},
												anyui.FlexItem{FixedDp: 156, Fn: func() {
													u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, 0, 18, func() {
														u.Label(endpoint, anyui.FontSize(fontMicro), anyui.Mono(),
															anyui.TextColor(uiPalette.TextMuted))
													})
												}},
											)
										} else {
											u.Label(item.Name, anyui.FontSize(fontBody), anyui.Bold(),
												anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.Ellipsis())
										}
										u.Label(subLine, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextSecondary),
											anyui.FillWidth(), anyui.Ellipsis())
									})
								}},
								anyui.FlexItem{FixedDp: 94, Fn: func() {
									if item.Active {
										bg := uiPalette.BgInteractive
										fg := uiPalette.TextSecondary
										if d.state.Phase == "ready" {
											bg = uiPalette.StatusSuccessBg
											fg = uiPalette.StatusSuccessText
										}
										u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, 0, rowH, func() {
											u.Badge(tr.ProfileActive, anyui.FontSize(10), anyui.Bold(),
												anyui.Bg(bg), anyui.TextColor(fg), anyui.Radius(radiusXS), anyui.Padding(7))
										})
									} else {
										u.PaddingXY(0, 6, func() {
											if uiButton(u, "select-key", tr.ProfileSelect, btnSecondary, locked,
												anyui.FillWidth(), anyui.Height(28), anyui.FontSize(fontMicro), anyui.Padding(6)) {
												d.switchToProfile(item.ID)
											}
										})
									}
								}},
								anyui.FlexItem{FixedDp: 28, Fn: func() {
									u.PaddingXY(0, 6, func() {
										if uiIconButton(u, "del-key", svgTrash, 28, true, locked,
											anyui.HoverBg(uiPalette.StatusDangerBg), anyui.TextColor(uiPalette.TextMuted),
											anyui.HoverTextColor(uiPalette.StatusDangerText)) {
											d.openDeleteKeyConfirm(item.ID, item.Name, item.Active)
										}
										u.Tooltip(tr.ProfileDeleteAction, u.CurrentArea())
									})
								}},
							)
						})
					})
				}
			})
		}, anyui.FillWidth(), anyui.AutoHeight(), anyui.Padding(0), anyui.Radius(radiusMD),
			anyui.Bg(uiPalette.BgSecondary), anyui.BorderColor(uiPalette.Border))
	})
}

func (d *desktop) switchToProfile(id string) {
	if d.protectDraft() {
		return
	}
	d.perform(func() error {
		if err := d.controller.switchProfile(id); err != nil {
			return err
		}
		return d.loadProfile()
	})
}

func (d *desktop) activeProfileLabel() string {
	if strings.TrimSpace(d.view.ActiveProfileName) != "" {
		return d.view.ActiveProfileName
	}
	return d.endpoint()
}

func (d *desktop) activeTrafficTotals() (uint64, uint64) {
	rx, tx := d.view.ActiveBytesRx, d.view.ActiveBytesTx
	if d.state.TotalRx > rx {
		rx = d.state.TotalRx
	}
	if d.state.TotalTx > tx {
		tx = d.state.TotalTx
	}
	return rx, tx
}

func (d *desktop) drawLogs(u *anyui.UI, compact bool) {
	tr := d.tr()
	d.events.ensureInit()

	actionW := anyui.Dp(210)
	if compact {
		actionW = 68
	}

	u.DockTop(spaceMD, 38, func() {
		u.RowFlex(spaceSM, 36,
			anyui.FlexItem{Weight: 1, Fn: func() {
				u.RowCentered(spaceSM, 36, func() {
					u.Label(tr.LogsTitle, anyui.FontSize(fontDisplay), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary))
					if len(d.events.entries) > 0 {
						u.Badge(strconv.Itoa(len(d.events.entries)),
							anyui.Mono(), anyui.FontSize(10),
							anyui.Bg(uiPalette.BgInteractive), anyui.TextColor(uiPalette.TextSecondary),
							anyui.Radius(radiusXS), anyui.Padding(6))
					}
					if errs := d.events.errorCount(); errs > 0 {
						u.Badge(fmt.Sprintf(tr.LogsErrorsFmt, errs),
							anyui.FontSize(10), anyui.Bg(uiPalette.StatusDangerBg),
							anyui.TextColor(uiPalette.StatusDangerText), anyui.Radius(radiusXS), anyui.Padding(6))
					}
				})
			}},
			anyui.FlexItem{FixedDp: actionW, Fn: func() {
				empty := len(d.events.entries) == 0
				if compact {
					u.RowFlex(spaceXS, 32,
						anyui.FlexItem{FixedDp: 32, Fn: func() {
							if uiIconButton(u, "logs-copy", svgCopy, 30, true, empty) {
								d.copySensitiveText(u, d.events.plainText(), tr.CopiedLogs, tr.ClipboardError)
							}
							u.Tooltip(tr.LogsCopyAll, u.CurrentArea())
						}},
						anyui.FlexItem{FixedDp: 32, Fn: func() {
							if uiIconButton(u, "logs-clear", svgTrash, 30, true, empty) {
								d.openClearLogsConfirm()
							}
							u.Tooltip(tr.LogsClear, u.CurrentArea())
						}},
					)
				} else {
					u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, spaceXS, 36, func() {
						if uiButton(u, "logs-copy", tr.LogsCopyAll, btnGhost, empty,
							anyui.Height(30), anyui.FontSize(fontCaption), anyui.Icon(svgCopy), anyui.Padding(10)) {
							d.copySensitiveText(u, d.events.plainText(), tr.CopiedLogs, tr.ClipboardError)
						}
						if uiButton(u, "logs-clear", tr.LogsClear, btnGhost, empty,
							anyui.Height(30), anyui.FontSize(fontCaption), anyui.Icon(svgTrash), anyui.Padding(10),
							anyui.HoverTextColor(uiPalette.StatusDangerText)) {
							d.openClearLogsConfirm()
						}
					})
				}
			}},
		)
	}, func() {
		if len(d.events.entries) == 0 {
			uiEmptyState(u, svgLog, tr.LogsEmptyTitle, tr.LogsEmptySubtitle, "", "")
			return
		}
		u.LogView("event-log", d.events.entries, &d.events.followTail,
			anyui.FillWidth(), anyui.FillHeight(), anyui.Bg(uiPalette.BgRecessed))
	})
}

func (d *desktop) drawModals(u *anyui.UI) {
	tr := d.tr()
	modalW := anyui.Dp(360)
	if w := anyui.Dp(u.CurrentArea().W); w > 0 && w-36 < modalW {
		modalW = max(w-36, 280)
	}

	u.Modal("confirm-quit-modal", &d.confirmQuitOpen, tr.QuitConfirmTitle, func() {
		u.Column(spaceMD, func() {
			u.Label(tr.QuitConfirmBody, anyui.FontSize(fontBody), anyui.TextColor(uiPalette.TextSecondary),
				anyui.FillWidth(), anyui.WordWrap())
			u.RowFlex(spaceSM, btnHeightMD,
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "modal-quit-cancel", tr.Cancel, btnSecondary, false, anyui.FillWidth()) {
						d.confirmQuitOpen = false
					}
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "modal-quit-confirm", tr.QuitConfirmAction, btnDanger, false, anyui.FillWidth(), anyui.Icon(svgLogOut)) {
						d.confirmQuitOpen = false
						d.quit()
					}
				}},
			)
		})
	}, anyui.Width(modalW), anyui.AutoHeight())

	u.Modal("confirm-logging-modal", &d.confirmLoggingOpen, tr.LoggingTitle, func() {
		u.Column(spaceMD, func() {
			u.Label(tr.LoggingRestart, anyui.FontSize(fontBody), anyui.TextColor(uiPalette.TextSecondary), anyui.FillWidth(), anyui.WordWrap())
			u.RowFlex(spaceSM, btnHeightMD,
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "modal-logging-cancel", tr.Cancel, btnSecondary, false, anyui.FillWidth()) {
						d.confirmLoggingOpen = false
					}
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "modal-logging-confirm", tr.LoggingApply, btnPrimary, d.settingsLocked(), anyui.FillWidth()) {
						d.confirmLoggingOpen = false
						d.applyLogging(!d.preferences.RouteLogging, true)
					}
				}})
		})
	}, anyui.Width(modalW), anyui.AutoHeight())
	u.Modal("confirm-clear-logs-modal", &d.confirmClearLogsOpen, tr.LogsClearTitle, func() {
		u.Column(spaceMD, func() {
			u.Label(tr.LogsClearBody, anyui.FontSize(fontBody), anyui.TextColor(uiPalette.TextSecondary),
				anyui.FillWidth(), anyui.WordWrap())
			u.RowFlex(spaceSM, btnHeightMD,
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "modal-logs-cancel", tr.Cancel, btnSecondary, false, anyui.FillWidth()) {
						d.confirmClearLogsOpen = false
					}
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "modal-logs-confirm", tr.LogsClear, btnDanger, false, anyui.FillWidth(), anyui.Icon(svgTrash)) {
						d.controller.takeSites()
						d.events.clear()
						d.confirmClearLogsOpen = false
					}
				}},
			)
		})
	}, anyui.Width(modalW), anyui.AutoHeight())

	u.Modal("confirm-remove-group-modal", &d.confirmRemoveGroupOpen, tr.RemoveGroupTitle, func() {
		u.Column(spaceMD, func() {
			u.Label(fmt.Sprintf(tr.RemoveGroupPrompt, d.pendingRemoveName, formatDomainCount(d.lang(), d.pendingRemoveCount)),
				anyui.FontSize(fontBody), anyui.TextColor(uiPalette.TextSecondary),
				anyui.FillWidth(), anyui.WordWrap())
			u.RowFlex(spaceSM, btnHeightMD,
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "modal-rm-cancel", tr.Cancel, btnSecondary, false, anyui.FillWidth()) {
						d.confirmRemoveGroupOpen = false
					}
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "modal-rm-confirm", tr.RemoveGroupAction, btnDanger, false, anyui.FillWidth(), anyui.Icon(svgTrash)) {
						d.applyRemoveGroup()
						d.confirmRemoveGroupOpen = false
						u.RequestRedraw()
					}
				}},
			)
		})
	}, anyui.Width(modalW), anyui.AutoHeight())

	u.Modal("confirm-delete-key-modal", &d.confirmDeleteKeyOpen, tr.ProfileDeleteTitle, func() {
		promptFmt := tr.ProfileDeletePrompt
		if d.pendingDeleteKeyActive && d.state.CanStop {
			promptFmt = tr.ProfileDeleteActivePrompt
		}
		u.Column(spaceMD, func() {
			u.Label(fmt.Sprintf(promptFmt, d.pendingDeleteKeyName),
				anyui.FontSize(fontBody), anyui.TextColor(uiPalette.TextSecondary),
				anyui.FillWidth(), anyui.WordWrap())
			u.RowFlex(spaceSM, btnHeightMD,
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "modal-delkey-cancel", tr.Cancel, btnSecondary, false, anyui.FillWidth()) {
						d.confirmDeleteKeyOpen = false
					}
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "modal-delkey-confirm", tr.ProfileDeleteAction, btnDanger, d.settingsLocked(), anyui.FillWidth(), anyui.Icon(svgTrash)) {
						targetID := d.pendingDeleteKeyID
						d.confirmDeleteKeyOpen = false
						d.submitSetup(func() (uint64, error) {
							return d.controller.deleteProfile(targetID)
						})
					}
				}},
			)
		})
	}, anyui.Width(modalW), anyui.AutoHeight())
}

func formatHealthSummary(h connectionHealth) string {
	sym := func(s string) string {
		switch s {
		case healthOK:
			return "✓"
		case healthDegraded, healthError:
			return "!"
		default:
			return ""
		}
	}
	var parts []string
	if s := sym(h.DNS); s != "" {
		parts = append(parts, "DNS "+s)
	}
	if s := sym(h.TCP); s != "" {
		parts = append(parts, "TCP "+s)
	}
	if h.UDP != healthDisabled {
		if s := sym(h.UDP); s != "" {
			parts = append(parts, "UDP "+s)
		}
	}
	return strings.Join(parts, " · ")
}

func (d *desktop) phaseLabel() string {
	tr := d.tr()
	switch d.state.Phase {
	case "starting":
		return tr.PhaseStarting
	case "ready":
		if d.state.HealthWarning != "" || d.state.Health.degraded() {
			return d.updateCopy("Ограничено", "Degraded")
		}
		return tr.PhaseReady
	case "stopping":
		return tr.PhaseStopping
	case "error":
		return tr.PhaseError
	default:
		return tr.PhaseIdle
	}
}

func (d *desktop) connectionModeLabel() string {
	tr := d.tr()
	if d.draft.AccessID != "" {
		return tr.StatusModeSelfHost
	}
	return tr.StatusModeVPS
}

func (d *desktop) endpoint() string {
	if d.view.PresetHost == "" {
		return "NetBridge"
	}
	if d.view.RelayPort > 0 {
		return net.JoinHostPort(d.view.PresetHost, strconv.Itoa(d.view.RelayPort))
	}
	return d.view.PresetHost
}

func (d *desktop) settingsLocked() bool {
	return d.state.Task != "" || d.state.Phase == "starting" || d.state.Phase == "stopping"
}

func (d *desktop) hasUnsavedConfig() bool {
	return d.routingDirty || d.serverDirty
}

// Changing the active profile reloads both editors. Keep the draft intact
// until the user has chosen to save or revert it.
func (d *desktop) protectDraft() bool {
	if !d.hasUnsavedConfig() {
		return false
	}
	d.showToast(d.tr().SaveOrRevertFirst, calloutWarning, 0)
	return true
}

func (d *desktop) updateDraftDirty() {
	cur := d.configFromForm()
	saved := d.view.Profile
	d.serverDirty = cur.DoH != strings.TrimSpace(saved.DoH) ||
		cur.DoHIP != strings.TrimSpace(saved.DoHIP) ||
		cur.UDPEnabled != saved.UDPEnabled ||
		cur.DisableDiscordProcess != saved.DisableDiscordProcess ||
		cur.HTTP3Enabled != saved.HTTP3Enabled || cur.KeepSystemProxy != saved.KeepSystemProxy || cur.LockLocalProxy != saved.LockLocalProxy || cur.StrictSelected != saved.StrictSelected || cur.BackupAccessID != saved.BackupAccessID
	d.routingDirty = cur.DNSDomains != d.savedDNSList ||
		cur.ProxyDomains != d.savedProxyList
}

func (d *desktop) revertRoutingDraft() {
	catalog := serviceCatalog(d.view.DomainCatalog)
	d.dns = newDomainEditor(groupDomains(d.view.Profile.DNSDomains, catalog))
	d.proxy = newDomainEditor(groupDomains(d.view.Profile.ProxyDomains, catalog))
	d.savedDNSList = d.dns.list()
	d.savedProxyList = d.proxy.list()
	d.routingDirty = false
}

func (d *desktop) revertServerDraft() {
	saved := d.view.Profile
	d.draft.DoH = saved.DoH
	d.draft.DoHIP = saved.DoHIP
	d.draft.UDPEnabled = saved.UDPEnabled
	d.draft.HTTP3Enabled = saved.HTTP3Enabled
	d.draft.DisableDiscordProcess = saved.DisableDiscordProcess
	d.draft.KeepSystemProxy, d.draft.LockLocalProxy, d.draft.StrictSelected, d.draft.BackupAccessID = saved.KeepSystemProxy, saved.LockLocalProxy, saved.StrictSelected, saved.BackupAccessID
	d.serverDirty = false
}

func (d *desktop) saveFormConfig() {
	d.perform(func() error {
		cfg := d.configFromForm()
		err := d.controller.save(cfg)
		if err == nil && cfg.AccessID != "" {
			if view, vErr := d.controller.viewProfile(); vErr == nil {
				d.view = view
			}
			d.savedDNSList = cfg.DNSDomains
			d.savedProxyList = cfg.ProxyDomains
			d.routingDirty = false
			d.serverDirty = false
			if cfg.AccessID != "" && d.controller.status().Task == "" {
				d.events.add(anyui.LogInfo, d.tr().LogEventSaved)
			}
		}
		return err
	})
	if d.messageIsErr && d.page == pageRouting {
		d.showToast(localizeBackendMessage(d.lang(), d.message), calloutError, 0)
	}
}

func (d *desktop) drawSave(u *anyui.UI, compact bool) {
	tr := d.tr()
	locked := d.settingsLocked()
	busyApply := d.state.Task == "publish" || d.state.Task == "apply"
	if d.serverDirty || busyApply {
		label := tr.Save
		switch {
		case d.state.Task == "publish":
			label = tr.Publishing
		case d.state.Task == "apply":
			label = tr.Applying
		case d.state.Phase == "ready":
			label = tr.SaveReconnect
		}
		narrow := compact || u.CurrentArea().W < 520
		uiCard(u, func() {
			if narrow {
				u.Column(spaceSM, func() {
					u.RowFlex(6, 18,
						anyui.FlexItem{FixedDp: 10, Fn: func() {
							u.CanvasView(func(c *anyui.Canvas, a anyui.Rect) {
								c.FillCircle(float32(a.X)+float32(a.W)/2, float32(a.Y)+float32(a.H)/2, u.ScaleF(3.2), uiPalette.StatusWarning)
							}, anyui.Width(10), anyui.Height(18))
						}},
						anyui.FlexItem{Weight: 1, Fn: func() {
							u.Label(tr.UnsavedChanges, anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextSecondary),
								anyui.FillWidth(), anyui.Ellipsis())
						}},
					)
					u.RowFlex(spaceSM, 32,
						anyui.FlexItem{FixedDp: 92, Fn: func() {
							if uiButton(u, "revert-server", tr.RevertChanges, btnGhost, locked,
								anyui.FillWidth(), anyui.Height(32), anyui.FontSize(fontCaption), anyui.Padding(6)) {
								d.revertServerDraft()
							}
						}},
						anyui.FlexItem{Weight: 1, Fn: func() {
							if uiButton(u, "save", label, btnPrimary, locked,
								anyui.FillWidth(), anyui.Height(32), anyui.FontSize(fontCaption), anyui.Padding(8)) {
								d.saveFormConfig()
							}
						}},
					)
				})
				return
			}
			u.RowFlex(spaceSM, 34,
				anyui.FlexItem{Weight: 1, Fn: func() {
					u.RowCentered(6, 34, func() {
						u.StatusDot(uiPalette.StatusWarning, tr.UnsavedChanges,
							anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextSecondary))
					})
				}},
				anyui.FlexItem{FixedDp: 96, Fn: func() {
					if uiButton(u, "revert-server", tr.RevertChanges, btnGhost, locked,
						anyui.FillWidth(), anyui.Height(32), anyui.FontSize(fontCaption), anyui.Padding(8)) {
						d.revertServerDraft()
					}
				}},
				anyui.FlexItem{FixedDp: 196, Fn: func() {
					if uiButton(u, "save", label, btnPrimary, locked,
						anyui.FillWidth(), anyui.Height(32), anyui.FontSize(fontCaption), anyui.Padding(10)) {
						d.saveFormConfig()
					}
				}},
			)
		}, anyui.Padding(10), anyui.BorderColor(uiPalette.StatusWarningBorder))
	}
	if d.state.Task == "setup" && d.state.Setup.Message != "" {
		uiCallout(u, calloutInfo, "", localizeBackendMessage(d.lang(), d.state.Setup.Message), "")
	}
	if d.message != "" {
		kind := calloutInfo
		if d.messageIsErr {
			kind = calloutError
		}
		if uiCallout(u, kind, "", localizeBackendMessage(d.lang(), d.message), "dismiss-save-msg") {
			d.message = ""
			d.messageIsErr = false
		}
	} else if d.state.Message != "" && (d.state.Phase == "error" || d.state.Issue) {
		uiCallout(u, calloutKindForState(d.state), "", localizeBackendMessage(d.lang(), d.state.Message), "")
	}
}

func (d *desktop) configFromForm() config {
	cfg := d.draft
	cfg.DNSDomains = d.dns.list()
	cfg.ProxyDomains = d.proxy.list()
	cfg.DoH = strings.TrimSpace(cfg.DoH)
	cfg.DoHIP = strings.TrimSpace(cfg.DoHIP)
	return cfg
}

func (d *desktop) perform(action func() error) {
	d.message = ""
	d.messageIsErr = false
	if err := action(); err != nil {
		d.message = err.Error()
		d.messageIsErr = true
		d.events.add(anyui.LogError, localizeBackendMessage(d.lang(), err.Error()))
	}
	d.refreshStatus()
}

func (d *desktop) toggleConnection() {
	d.perform(func() error {
		cur := d.controller.status()
		if cur.CanStop {
			d.controller.stop()
			return nil
		}
		if cur.Phase == "stopping" || cur.Phase == "starting" || cur.Task != "" {
			return nil
		}
		return d.controller.startSaved()
	})
}

func (d *desktop) applyLogging(enabled, confirmRestart bool) {
	d.preferencesErr = ""
	if err := d.controller.setRouteLogging(enabled, confirmRestart); err != nil {
		d.preferencesErr = err.Error()
		d.events.add(anyui.LogError, localizeBackendMessage(d.lang(), err.Error()))
		return
	}
	d.preferences.RouteLogging = enabled
	if !enabled {
		d.events.clearSites()
	}
	d.refreshStatus()
}

func (d *desktop) savePreference(value *bool, save func(bool) error) {
	d.preferencesErr = ""
	if err := save(*value); err != nil {
		*value = !*value
		d.preferencesErr = err.Error()
		d.events.add(anyui.LogError, localizeBackendMessage(d.lang(), err.Error()))
	}
}

func (d *desktop) copyText(_ *anyui.UI, text, confirmation, errTitle string) {
	if err := setClipboardTextWithOwner(d.hwnd.Load(), text, false); err != nil {
		d.showToast(errTitle+": "+localizeBackendMessage(d.lang(), err.Error()), calloutError, 0)
		return
	}
	d.showToast(confirmation, calloutSuccess, 2600*time.Millisecond)
}

func (d *desktop) copySensitiveText(_ *anyui.UI, text, confirmation, errTitle string) {
	if err := setClipboardTextWithOwner(d.hwnd.Load(), text, true); err != nil {
		d.showToast(errTitle+": "+localizeBackendMessage(d.lang(), err.Error()), calloutError, 0)
		return
	}
	d.showToast(confirmation, calloutSuccess, 2600*time.Millisecond)
}

func formatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	total := int(d.Seconds())
	h := total / 3600
	m := (total % 3600) / 60
	s := total % 60
	if h > 0 {
		return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%02d:%02d", m, s)
}
