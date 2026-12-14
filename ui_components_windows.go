// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/kirpicheff/anyui"
)

type buttonVariant uint8

const (
	btnSecondary buttonVariant = iota
	btnPrimary
	btnGhost
	btnDanger
)

type calloutKind uint8

const (
	calloutInfo calloutKind = iota
	calloutSuccess
	calloutWarning
	calloutError
)

var transparentColor = anyui.RGBA(0, 0, 0, 0)

// uiButton renders a crisp native button without leaving AnyUI's default stuck
// focus outline after mouse clicks.
func uiButton(u *anyui.UI, id, label string, variant buttonVariant, disabled bool, opts ...anyui.Option) bool {
	base := []anyui.Option{
		anyui.Height(btnHeightMD),
		anyui.Radius(radiusSM),
		anyui.FontSize(fontBody),
		anyui.Padding(12),
		anyui.Disabled(disabled),
	}
	switch variant {
	case btnPrimary:
		base = append(base,
			anyui.Primary(),
			anyui.Bg(uiPalette.BtnPrimaryBg),
			anyui.HoverBg(uiPalette.BtnPrimaryHover),
			anyui.TextColor(uiPalette.TextOnPrimary),
			anyui.BorderColor(uiPalette.BtnPrimaryBg),
			anyui.HoverBorderColor(uiPalette.BtnPrimaryHover),
			anyui.FocusBorderColor(uiPalette.BorderFocus),
			anyui.Bold(),
		)
	case btnGhost:
		base = append(base,
			anyui.Ghost(),
			anyui.Bg(transparentColor),
			anyui.HoverBg(uiPalette.BgInteractive),
			anyui.BorderColor(transparentColor),
			anyui.HoverBorderColor(transparentColor),
			anyui.FocusBorderColor(uiPalette.BorderFocus),
			anyui.TextColor(uiPalette.TextSecondary),
			anyui.HoverTextColor(uiPalette.TextPrimary),
		)
	case btnDanger:
		base = append(base,
			anyui.Bg(uiPalette.StatusDangerBg),
			anyui.HoverBg(uiPalette.StatusDangerHover),
			anyui.BorderColor(uiPalette.StatusDangerBorder),
			anyui.HoverBorderColor(uiPalette.StatusDanger),
			anyui.FocusBorderColor(uiPalette.StatusDanger),
			anyui.TextColor(uiPalette.StatusDangerText),
			anyui.HoverTextColor(uiPalette.TextPrimary),
		)
	default:
		base = append(base,
			anyui.Secondary(),
			anyui.Bg(uiPalette.BgInteractive),
			anyui.HoverBg(uiPalette.BgInteractiveHover),
			anyui.BorderColor(uiPalette.Border),
			anyui.HoverBorderColor(uiPalette.BorderHover),
			anyui.FocusBorderColor(uiPalette.BorderFocus),
			anyui.TextColor(uiPalette.TextPrimary),
		)
	}
	clicked := u.Button(id, label, append(base, opts...)...)
	if clicked {
		u.SetFocus("")
	}
	return clicked
}

// uiIconButton renders a clean icon-only button without stuck focus borders.
func uiIconButton(u *anyui.UI, id, iconSVG string, size anyui.Dp, ghost bool, disabled bool, opts ...anyui.Option) bool {
	base := []anyui.Option{
		anyui.Width(size),
		anyui.Height(size),
		anyui.Radius(radiusSM),
		anyui.Disabled(disabled),
	}
	if ghost {
		base = append(base,
			anyui.Ghost(),
			anyui.Bg(transparentColor),
			anyui.HoverBg(uiPalette.BgInteractive),
			anyui.BorderColor(transparentColor),
			anyui.HoverBorderColor(transparentColor),
			anyui.FocusBorderColor(uiPalette.BorderFocus),
			anyui.TextColor(uiPalette.TextSecondary),
			anyui.HoverTextColor(uiPalette.TextPrimary),
		)
	} else {
		base = append(base,
			anyui.Secondary(),
			anyui.Bg(uiPalette.BgInteractive),
			anyui.HoverBg(uiPalette.BgInteractiveHover),
			anyui.BorderColor(uiPalette.Border),
			anyui.HoverBorderColor(uiPalette.BorderHover),
			anyui.FocusBorderColor(uiPalette.BorderFocus),
			anyui.TextColor(uiPalette.TextSecondary),
			anyui.HoverTextColor(uiPalette.TextPrimary),
		)
	}
	clicked := u.IconButton(id, iconSVG, append(base, opts...)...)
	if clicked {
		u.SetFocus("")
	}
	return clicked
}

func uiCard(u *anyui.UI, draw func(), opts ...anyui.Option) {
	base := []anyui.Option{
		anyui.FillWidth(),
		anyui.AutoHeight(),
		anyui.Padding(14),
		anyui.Radius(radiusMD),
		anyui.Bg(uiPalette.BgSecondary),
		anyui.BorderColor(uiPalette.BorderSubtle),
	}
	u.Card(draw, append(base, opts...)...)
}

func uiGroupSection(u *anyui.UI, title string, draw func()) {
	u.Column(0, func() {
		if title != "" {
			u.PaddingXY(4, 0, func() {
				u.Label(title, anyui.FontSize(fontCaption), anyui.Bold(), anyui.TextColor(uiPalette.TextMuted))
			})
			u.Spacer(10)
		}
		u.Card(draw,
			anyui.FillWidth(),
			anyui.AutoHeight(),
			anyui.Padding(0),
			anyui.Radius(radiusMD),
			anyui.Bg(uiPalette.BgSecondary),
			anyui.BorderColor(uiPalette.Border),
		)
	})
}

func uiDivider(u *anyui.UI) {
	u.Separator(anyui.Bg(uiPalette.BorderSubtle))
}

func uiInsetDivider(u *anyui.UI) {
	u.PaddingXY(14, 0, func() {
		u.Separator(anyui.Bg(uiPalette.BorderSubtle))
	})
}

func uiKicker(u *anyui.UI, text string) {
	u.Label(text,
		anyui.FontSize(fontCaption),
		anyui.Bold(),
		anyui.TextColor(uiPalette.TextMuted),
		anyui.FillWidth(),
		anyui.Ellipsis(),
	)
}

func uiPageHeader(u *anyui.UI, title, subtitle string) {
	u.Column(3, func() {
		u.Label(title, anyui.FontSize(fontDisplay), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.WordWrap())
		if subtitle != "" {
			u.Label(subtitle, anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextSecondary), anyui.FillWidth(), anyui.WordWrap())
		}
	})
}

func uiBackBar(u *anyui.UI, backID, backLabel, title string, disabled bool, onBack func()) {
	u.RowFlex(spaceSM, 34,
		anyui.FlexItem{FixedDp: 96, Fn: func() {
			if uiButton(u, backID, backLabel, btnGhost, disabled,
				anyui.Icon(svgChevronLeft), anyui.Height(32), anyui.Padding(8), anyui.FontSize(fontBody)) {
				if onBack != nil {
					onBack()
				}
			}
		}},
		anyui.FlexItem{Weight: 1, Fn: func() {
			if title != "" {
				u.RowCentered(0, 32, func() {
					u.Label(title, anyui.FontSize(fontHeading), anyui.Bold(),
						anyui.TextColor(uiPalette.TextPrimary), anyui.Ellipsis())
				})
			}
		}},
	)
}

func uiField(u *anyui.UI, id, label, placeholder string, value *string, opts ...anyui.Option) bool {
	if label != "" {
		u.Label(label, anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextSecondary), anyui.FillWidth(), anyui.WordWrap())
	}
	base := []anyui.Option{
		anyui.FillWidth(),
		anyui.Height(inputHeight),
		anyui.FontSize(fontBody),
		anyui.Radius(radiusSM),
		anyui.Bg(uiPalette.BgRecessed),
		anyui.BorderColor(uiPalette.Border),
		anyui.FocusBorderColor(uiPalette.BorderFocus),
	}
	return u.TextInput(id, value, placeholder, append(base, opts...)...)
}

func uiToggleControl(u *anyui.UI, id, label string, value *bool, disabled bool) bool {
	changed := u.Toggle(id, label, value,
		anyui.Bg(uiPalette.ToggleTrackOn),
		anyui.FontSize(fontBody),
		anyui.Disabled(disabled),
	)
	if changed {
		u.SetFocus("")
	}
	return changed
}

// Reserve lines for wrapped labels at narrow widths. RowFlex requires a fixed
// height even inside an auto-sized settings card.
func settingsRowHeight(u *anyui.UI, controlWidth int, title, desc string) anyui.Dp {
	width := max(u.CurrentArea().W-controlWidth-int(spaceMD), 140)
	titleRows := max((utf8.RuneCountInString(title)*78+width*10-1)/(width*10), 1)
	if desc == "" {
		return anyui.Dp(34 + 18*(titleRows-1))
	}
	descRows := max((utf8.RuneCountInString(desc)*62+width*10-1)/(width*10), 1)
	height := 42 + 16*(descRows-1) + 18*(titleRows-1)
	return anyui.Dp(height)
}

func uiSettingRow(u *anyui.UI, id, title, desc string, value *bool, disabled bool, disabledTip string) bool {
	changed := false
	titleCol := uiPalette.TextPrimary
	descCol := uiPalette.TextSecondary
	if disabled {
		titleCol = uiPalette.TextMuted
		descCol = uiPalette.TextMuted
	}
	rowH := settingsRowHeight(u, 46, title, desc)
	u.RowFlex(spaceMD, rowH,
		anyui.FlexItem{Weight: 1, Fn: func() {
			u.RowCentered(0, rowH, func() {
				u.Column(2, func() {
					u.Label(title, anyui.FontSize(fontBody), anyui.TextColor(titleCol), anyui.FillWidth(), anyui.WordWrap())
					if desc != "" {
						u.Label(desc, anyui.FontSize(fontMicro), anyui.TextColor(descCol), anyui.FillWidth(), anyui.WordWrap())
					}
				})
			})
		}},
		anyui.FlexItem{FixedDp: 46, Fn: func() {
			u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, 0, rowH, func() {
				if uiToggleControl(u, id, "", value, disabled) {
					changed = true
				}
				if disabled && disabledTip != "" {
					u.Tooltip(disabledTip, u.CurrentArea())
				}
			})
		}},
	)
	return changed
}

func uiGroupedSettingRow(u *anyui.UI, id, title, desc string, value *bool, disabled bool, disabledTip string) bool {
	changed := false
	u.PaddingXY(14, 8, func() {
		changed = uiSettingRow(u, id, title, desc, value, disabled, disabledTip)
	})
	return changed
}

func uiActionRow(u *anyui.UI, id, title, desc, actionLabel, iconSVG string, variant buttonVariant, disabled bool) bool {
	clicked := false
	rowH := settingsRowHeight(u, 124, title, desc)
	padY := (rowH - 30) / 2
	u.RowFlex(spaceMD, rowH,
		anyui.FlexItem{Weight: 1, Fn: func() {
			u.RowCentered(0, rowH, func() {
				u.Column(2, func() {
					u.Label(title, anyui.FontSize(fontBody), anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.WordWrap())
					if desc != "" {
						u.Label(desc, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextSecondary), anyui.FillWidth(), anyui.WordWrap())
					}
				})
			})
		}},
		anyui.FlexItem{FixedDp: 124, Fn: func() {
			u.PaddingXY(0, padY, func() {
				opts := []anyui.Option{anyui.FillWidth(), anyui.Height(30), anyui.FontSize(fontCaption), anyui.Padding(8)}
				if iconSVG != "" {
					opts = append(opts, anyui.Icon(iconSVG))
				}
				if uiButton(u, id, actionLabel, variant, disabled, opts...) {
					clicked = true
				}
			})
		}},
	)
	return clicked
}

func uiGroupedActionRow(u *anyui.UI, id, title, desc, actionLabel, iconSVG string, variant buttonVariant, disabled bool) bool {
	clicked := false
	u.PaddingXY(14, 8, func() {
		clicked = uiActionRow(u, id, title, desc, actionLabel, iconSVG, variant, disabled)
	})
	return clicked
}

func statusVisuals(phase, task string, issue bool) (dot, bg, border, fg anyui.Color, busy bool) {
	switch {
	case phase == "error":
		return uiPalette.StatusDanger, uiPalette.StatusDangerBg, uiPalette.StatusDangerBorder, uiPalette.StatusDangerText, false
	case phase == "starting" || phase == "stopping" || task != "":
		return uiPalette.StatusWarning, uiPalette.StatusWarningBg, uiPalette.StatusWarningBorder, uiPalette.StatusWarningText, true
	case phase == "ready" && issue:
		return uiPalette.StatusWarning, uiPalette.StatusWarningBg, uiPalette.StatusWarningBorder, uiPalette.StatusWarningText, false
	case phase == "ready":
		return uiPalette.StatusSuccess, uiPalette.StatusSuccessBg, uiPalette.StatusSuccessBorder, uiPalette.StatusSuccessText, false
	default:
		return uiPalette.StatusIdle, uiPalette.BgInteractive, uiPalette.Border, uiPalette.TextSecondary, false
	}
}

func estimateCalloutHeight(title, message string, availW anyui.Dp) anyui.Dp {
	charsPerLine := max(int(availW*10/86), 14)
	lines := 0
	if strings.TrimSpace(title) != "" {
		tRunes := len([]rune(strings.TrimSpace(title)))
		lines += max((tRunes+charsPerLine-1)/charsPerLine, 1)
	}
	for _, seg := range strings.Split(strings.TrimSpace(message), "\n") {
		n := len([]rune(seg))
		if n == 0 {
			lines++
			continue
		}
		lines += (n + charsPerLine - 1) / charsPerLine
	}
	if lines < 1 {
		lines = 1
	}
	h := anyui.Dp(lines * 18)
	if strings.TrimSpace(title) != "" {
		h += 4
	}
	if h < 20 {
		h = 20
	}
	return h
}

// uiCallout renders a quiet, slim alert strip with a clean semantic indicator
// and optional dismiss control.
func uiCallout(u *anyui.UI, kind calloutKind, title, message string, dismissID string) bool {
	if strings.TrimSpace(message) == "" {
		return false
	}
	dismissed := false
	bg := uiPalette.BgSecondary
	border := uiPalette.Border
	accent := uiPalette.TextSecondary
	textCol := uiPalette.TextPrimary
	icon := svgInfo
	switch kind {
	case calloutError:
		bg = uiPalette.StatusDangerBg
		border = uiPalette.StatusDangerBorder
		accent = uiPalette.StatusDanger
		textCol = uiPalette.StatusDangerText
		icon = svgAlert
	case calloutWarning:
		bg = uiPalette.StatusWarningBg
		border = uiPalette.StatusWarningBorder
		accent = uiPalette.StatusWarning
		textCol = uiPalette.StatusWarningText
		icon = svgAlert
	case calloutSuccess:
		bg = uiPalette.StatusSuccessBg
		border = uiPalette.StatusSuccessBorder
		accent = uiPalette.StatusSuccess
		textCol = uiPalette.StatusSuccessText
		icon = svgCheck
	}
	availW := anyui.Dp(u.CurrentArea().W) - 48
	if dismissID != "" {
		availW -= 24
	}
	title = strings.TrimSpace(title)
	rowH := estimateCalloutHeight(title, message, availW)
	u.Card(func() {
		items := []anyui.FlexItem{
			{FixedDp: 16, Fn: func() {
				u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
					sz := u.Scale(13).Int()
					c.DrawSVG(icon, area.X, area.Y+u.Scale(2).Int(), sz, accent)
				}, anyui.Width(16), anyui.Height(rowH))
			}},
			{Weight: 1, Fn: func() {
				if title != "" {
					u.Column(2, func() {
						u.Label(title, anyui.FontSize(fontCaption), anyui.Bold(), anyui.TextColor(textCol), anyui.FillWidth(), anyui.WordWrap())
						u.Label(message, anyui.FontSize(fontCaption), anyui.TextColor(textCol), anyui.FillWidth(), anyui.WordWrap())
					})
				} else {
					u.Label(message, anyui.FontSize(fontCaption), anyui.TextColor(textCol), anyui.FillWidth(), anyui.WordWrap())
				}
			}},
		}
		if dismissID != "" {
			items = append(items, anyui.FlexItem{FixedDp: 20, Fn: func() {
				if uiIconButton(u, dismissID, svgClose, 20, true, false, anyui.Radius(radiusXS)) {
					dismissed = true
				}
			}})
		}
		u.RowFlex(spaceSM, rowH, items...)
	}, anyui.FillWidth(), anyui.AutoHeight(), anyui.Padding(8), anyui.Radius(radiusSM), anyui.Bg(bg), anyui.BorderColor(border))
	return dismissed
}

func uiEmptyState(u *anyui.UI, iconSVG, title, subtitle, actionID, actionLabel string) bool {
	clicked := false
	uiCard(u, func() {
		u.ColumnCentered(spaceSM, func() {
			u.Spacer(spaceMD)
			u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
				cx, cy := area.X+area.W/2, area.Y+area.H/2
				boxSz := u.Scale(40).Int()
				box := anyui.Rect{X: cx - boxSz/2, Y: cy - boxSz/2, W: boxSz, H: boxSz}
				c.DrawRoundedBox(box, u.ScaleF(radiusMD), uiPalette.BgInteractive, 1, uiPalette.Border)
				icSz := u.Scale(18).Int()
				c.DrawSVG(iconSVG, cx-icSz/2, cy-icSz/2, icSz, uiPalette.TextSecondary)
			}, anyui.FillWidth(), anyui.Height(44))
			u.Label(title, anyui.FontSize(fontSubheading), anyui.Bold(),
				anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.TextAlignCenter())
			if subtitle != "" {
				u.Label(subtitle, anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextSecondary),
					anyui.FillWidth(), anyui.WordWrap(), anyui.TextAlignCenter())
			}
			if actionID != "" && actionLabel != "" {
				u.Spacer(spaceXS)
				if uiButton(u, actionID, actionLabel, btnSecondary, false, anyui.Height(30), anyui.FontSize(fontCaption)) {
					clicked = true
				}
			}
			u.Spacer(spaceMD)
		})
	}, anyui.Padding(16))
	return clicked
}

func uiStepBar(u *anyui.UI, current int, steps []string) {
	if len(steps) == 0 {
		return
	}
	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		n := len(steps)
		segW := area.W / n
		barH := u.Scale(2).Int()
		gap := u.Scale(6).Int()
		for i, label := range steps {
			x := area.X + i*segW
			w := segW - gap
			if i == n-1 {
				w = area.X + area.W - x
			}
			barCol := uiPalette.Border
			txtCol := uiPalette.TextMuted
			if i < current {
				barCol = uiPalette.Accent.WithAlpha(160)
				txtCol = uiPalette.TextSecondary
			} else if i == current {
				barCol = uiPalette.Accent
				txtCol = uiPalette.TextPrimary
			}
			c.FillRoundedRect(anyui.Rect{X: x, Y: area.Y, W: max(w, 8), H: barH}, u.ScaleF(1), barCol)
			lblRect := dpRectFromPx(u, anyui.Rect{X: x, Y: area.Y + u.Scale(6).Int(), W: max(w, 8), H: u.Scale(16).Int()})
			u.LayoutRect(lblRect, func() {
				opts := []anyui.Option{anyui.FontSize(fontMicro), anyui.TextColor(txtCol), anyui.Ellipsis()}
				if i == current {
					opts = append(opts, anyui.Bold())
				}
				u.Label(fmt.Sprintf("%d. %s", i+1, label), opts...)
			})
		}
	}, anyui.FillWidth(), anyui.Height(24))
}

func uiHint(u *anyui.UI, text string) {
	u.Label(text, anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextSecondary), anyui.FillWidth(), anyui.WordWrap())
}
