// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"math"

	"github.com/kirpicheff/anyui"
)

// uiPalette defines NetBridge's pure black and light-black monochrome color
// system with crisp neutral contrast and restrained semantic status tones.
var uiPalette = struct {
	BgPrimary          anyui.Color
	BgSecondary        anyui.Color
	BgElevated         anyui.Color
	BgInteractive      anyui.Color
	BgInteractiveHover anyui.Color
	BgInteractiveDown  anyui.Color
	BgRecessed         anyui.Color
	BgSidebar          anyui.Color

	Border       anyui.Color
	BorderSubtle anyui.Color
	BorderHover  anyui.Color
	BorderFocus  anyui.Color

	TextPrimary   anyui.Color
	TextSecondary anyui.Color
	TextMuted     anyui.Color
	TextOnPrimary anyui.Color

	Accent          anyui.Color
	AccentSoft      anyui.Color
	BtnPrimaryBg    anyui.Color
	BtnPrimaryHover anyui.Color
	BtnPrimaryDown  anyui.Color

	ToggleTrackOn anyui.Color

	StatusSuccess       anyui.Color
	StatusSuccessBg     anyui.Color
	StatusSuccessBorder anyui.Color
	StatusSuccessText   anyui.Color

	StatusWarning       anyui.Color
	StatusWarningBg     anyui.Color
	StatusWarningBorder anyui.Color
	StatusWarningText   anyui.Color

	StatusDanger       anyui.Color
	StatusDangerBg     anyui.Color
	StatusDangerHover  anyui.Color
	StatusDangerBorder anyui.Color
	StatusDangerText   anyui.Color

	StatusIdle anyui.Color
}{
	BgPrimary:          anyui.Hex(0x080808),
	BgSecondary:        anyui.Hex(0x121212),
	BgElevated:         anyui.Hex(0x181818),
	BgInteractive:      anyui.Hex(0x1E1E1E),
	BgInteractiveHover: anyui.Hex(0x282828),
	BgInteractiveDown:  anyui.Hex(0x151515),
	BgRecessed:         anyui.Hex(0x0B0B0B),
	BgSidebar:          anyui.Hex(0x0D0D0D),

	Border:       anyui.Hex(0x262626),
	BorderSubtle: anyui.Hex(0x1B1B1B),
	BorderHover:  anyui.Hex(0x3A3A3A),
	BorderFocus:  anyui.Hex(0x6E6E6E),

	TextPrimary:   anyui.Hex(0xF4F4F4),
	TextSecondary: anyui.Hex(0x9A9A9A),
	TextMuted:     anyui.Hex(0x787878),
	TextOnPrimary: anyui.Hex(0x0A0A0A),

	Accent:          anyui.Hex(0xEDEDED),
	AccentSoft:      anyui.RGBA(255, 255, 255, 18),
	BtnPrimaryBg:    anyui.Hex(0xEDEDED),
	BtnPrimaryHover: anyui.Hex(0xFFFFFF),
	BtnPrimaryDown:  anyui.Hex(0xD4D4D4),

	ToggleTrackOn: anyui.Hex(0x22C55E),

	StatusSuccess:       anyui.Hex(0x22C55E),
	StatusSuccessBg:     anyui.Hex(0x0E1D13),
	StatusSuccessBorder: anyui.Hex(0x1D3F29),
	StatusSuccessText:   anyui.Hex(0x86EFAC),

	StatusWarning:       anyui.Hex(0xEAB308),
	StatusWarningBg:     anyui.Hex(0x1E190B),
	StatusWarningBorder: anyui.Hex(0x403414),
	StatusWarningText:   anyui.Hex(0xFDE047),

	StatusDanger:       anyui.Hex(0xEF4444),
	StatusDangerBg:     anyui.Hex(0x1F0F10),
	StatusDangerHover:  anyui.Hex(0x2E1618),
	StatusDangerBorder: anyui.Hex(0x471E20),
	StatusDangerText:   anyui.Hex(0xFCA5A5),

	StatusIdle: anyui.Hex(0x737373),
}

// uiMetrics defines the spacing scale, typography sizes, radii, and layout dimensions.
const (
	spaceXS  anyui.Dp = 4
	spaceSM  anyui.Dp = 8
	spaceMD  anyui.Dp = 12
	spaceLG  anyui.Dp = 16
	spaceXL  anyui.Dp = 20
	space2XL anyui.Dp = 24

	radiusXS float32 = 5
	radiusSM float32 = 7
	radiusMD float32 = 10
	radiusLG float32 = 12

	fontDisplay    anyui.Dp = 20
	fontHeading    anyui.Dp = 16
	fontSubheading anyui.Dp = 14
	fontBody       anyui.Dp = 13
	fontCaption    anyui.Dp = 12
	fontMicro      anyui.Dp = 11

	btnHeightSM anyui.Dp = 30
	btnHeightMD anyui.Dp = 36
	btnHeightLG anyui.Dp = 42
	inputHeight anyui.Dp = 36

	titleBarHeight    anyui.Dp = 36
	sidebarWidth      anyui.Dp = 196
	bottomNavHeight   anyui.Dp = 52
	compactBreakpoint anyui.Dp = 660

	defaultWindowWidth  = 840
	defaultWindowHeight = 560
	minWindowWidth      = 410
	minWindowHeight     = 470
)

func desktopTheme() anyui.Theme {
	return anyui.Theme{
		Bg:                uiPalette.BgPrimary,
		Surface:           uiPalette.BgInteractive,
		SurfaceDark:       uiPalette.BgRecessed,
		Card:              uiPalette.BgSecondary,
		Border:            uiPalette.Border,
		BorderFocus:       uiPalette.BorderHover, // Keep default control focus subtle; text inputs override with BorderFocus
		TextPrimary:       uiPalette.TextPrimary,
		TextMuted:         uiPalette.TextSecondary,
		Accent:            uiPalette.BtnPrimaryBg,
		AccentHover:       uiPalette.BtnPrimaryHover,
		AccentDown:        uiPalette.BtnPrimaryDown,
		BtnSecondary:      uiPalette.BgInteractive,
		BtnSecondaryHover: uiPalette.BgInteractiveHover,
		Success:           uiPalette.StatusSuccess,
		Warning:           uiPalette.StatusWarning,
		Danger:            uiPalette.StatusDanger,
		RadiusSm:          radiusSM,
		RadiusMd:          radiusMD,
		RadiusLg:          radiusLG,
	}
}

func lerpColor(a, b anyui.Color, t float32) anyui.Color {
	if t <= 0 {
		return a
	}
	if t >= 1 {
		return b
	}
	mix := func(x, y uint8) uint8 {
		return uint8(float32(x) + (float32(y)-float32(x))*t + 0.5)
	}
	return anyui.RGBA(mix(a.R, b.R), mix(a.G, b.G), mix(a.B, b.B), mix(a.A, b.A))
}

func dpRectFromPx(u *anyui.UI, r anyui.Rect) anyui.Rect {
	x1 := int(math.Round(float64(u.PxToDp(anyui.Px(r.X)))))
	y1 := int(math.Round(float64(u.PxToDp(anyui.Px(r.Y)))))
	x2 := int(math.Round(float64(u.PxToDp(anyui.Px(r.X + r.W)))))
	y2 := int(math.Round(float64(u.PxToDp(anyui.Px(r.Y + r.H)))))
	return anyui.Rect{X: x1, Y: y1, W: max(x2-x1, 0), H: max(y2-y1, 0)}
}
