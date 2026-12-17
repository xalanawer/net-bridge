// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/kirpicheff/anyui"
)

const (
	inviteTextLimit = 196736
	privateKeyLimit = 64 << 10
)

type setupForm struct {
	guestSummary                     string
	reviewRoutes                     string
	connectionOnly                   bool
	reviewed                         string
	guestAction, guest               string
	guestExpiresDays                 string
	guestMaxMbps                     string
	task                             uint64
	message                          string
	messageIsErr                     bool
	profileName                      string
	returnPage                       desktopPage
	key                              string
	showKey                          bool
	ip, user, sshPort, relayPort     string
	fingerprint                      string
	password, privateKey, passphrase string
	showPassword, showPrivateKey     bool
	usePrivateKey                    bool
	confirm                          string
	installation                     *selfHostInstallation
	connectWhenReady                 bool
	shareOnly                        bool
	openFirewall                     bool
	installSNI                       bool
}

func (d *desktop) resetSetup() {
	d.setup = setupForm{user: "root", sshPort: "22", relayPort: "9443", guestExpiresDays: "30"}
	d.credScopeGen++
}

func (d *desktop) openSetup(page desktopPage) {
	if d.isMainShellPage() && d.protectDraft() {
		return
	}
	d.message = ""
	d.messageIsErr = false
	d.refreshStatus()
	d.resetSetup()
	d.shareKey = ""
	if page == pageRemove || page == pageRevoke || page == pageRotateCert {
		d.setup.ip = d.view.PresetHost
		d.setup.relayPort = strconv.Itoa(d.view.RelayPort)
		if page == pageRevoke {
			d.setup.shareOnly = true
		}
	}
	d.page = page
}

func (d *desktop) centeredSetupContainer(u *anyui.UI, maxW anyui.Dp, fn func()) {
	avail := anyui.Dp(u.CurrentArea().W)
	if avail > maxW+32 {
		side := (avail - maxW) / 2
		u.PaddingXY(side, 18, fn)
		return
	}
	u.PaddingXY(16, 14, fn)
}

func (d *desktop) drawWelcome(u *anyui.UI) {
	tr := d.tr()
	d.centeredSetupContainer(u, 420, func() {
		u.DockBottom(spaceMD, 52, func() {
			u.ScrollView("welcome", func() {
				u.Column(spaceLG, func() {
					// Clean centered atmospheric brand lockup (no cheesy flowchart box).
					u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
						cx, cy := area.X+area.W/2, area.Y+area.H/2
						maxR := min(area.W/2, area.H/2) - u.Scale(4).Int()
						glowR := min(u.Scale(74).Int(), maxR)
						if glowR > u.Scale(34).Int() {
							c.FillRadialGradient(
								anyui.Rect{X: cx - glowR, Y: cy - glowR, W: glowR * 2, H: glowR * 2},
								anyui.CornerRadii{},
								anyui.RadialGradient{
									CenterX: 0.5, CenterY: 0.5, Radius: 0.5,
									Stops: []anyui.GradientStop{
										{Pos: 0, Color: uiPalette.Accent.WithAlpha(24)},
										{Pos: 0.45, Color: uiPalette.Accent.WithAlpha(8)},
										{Pos: 0.92, Color: transparentColor},
										{Pos: 1, Color: transparentColor},
									},
								},
							)
						}
						sz := u.Scale(68).Int()
						emblem := anyui.Rect{X: cx - sz/2, Y: cy - sz/2, W: sz, H: sz}
						c.DrawBoxShadowOuter(emblem, anyui.BoxShadow{
							OffsetY: u.ScaleF(6),
							Blur:    u.ScaleF(20),
							Color:   anyui.RGBA(0, 0, 0, 110),
							Radii:   anyui.UniformRadii(u.ScaleF(16)),
						})
						c.DrawRoundedBox(emblem, u.ScaleF(16), uiPalette.BgElevated, 1.2, uiPalette.BorderHover)
						pad := u.Scale(14).Int()
						c.DrawImage(anyui.Rect{X: emblem.X + pad, Y: emblem.Y + pad, W: emblem.W - pad*2, H: emblem.H - pad*2}, d.logo, anyui.ScaleFit)
					}, anyui.FillWidth(), anyui.Height(112))

					u.ColumnCentered(spaceSM, func() {
						u.Label("NetBridge", anyui.FontSize(28), anyui.Bold(),
							anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.TextAlignCenter())
						u.Label(tr.WelcomeTagline, anyui.FontSize(fontBody), anyui.WordWrap(),
							anyui.FillWidth(), anyui.TextAlignCenter(), anyui.TextColor(uiPalette.TextSecondary))
						u.Spacer(spaceSM)
						u.Label("Wintun TUN  ·  FakeIP + DoH  ·  Self-Hosted", anyui.FontSize(fontMicro),
							anyui.TextColor(uiPalette.TextMuted), anyui.FillWidth(), anyui.TextAlignCenter())
					})

					if d.message != "" {
						kind := calloutInfo
						if d.messageIsErr {
							kind = calloutError
						}
						if uiCallout(u, kind, "", localizeBackendMessage(d.lang(), d.message), "dismiss-welcome-msg") {
							d.message = ""
							d.messageIsErr = false
						}
					}
					d.drawApplicationUpdate(u)
				})
			}, anyui.Padding(1))
		}, func() {
			if uiButton(u, "start-setup", tr.WelcomeStart, btnPrimary, false,
				anyui.FillWidth(), anyui.Height(44), anyui.FontSize(fontSubheading), anyui.Radius(radiusMD)) {
				d.openSetup(pageChoose)
			}
		})
	})
}

func (d *desktop) drawSetup(u *anyui.UI) {
	tr := d.tr()
	page := d.page
	pending := d.state.Task == "setup"
	scroll := []anyui.Option{anyui.Padding(1)}
	if d.setup.fingerprint != "" && (page == pageHost || page == pageRemove || page == pageRevoke || page == pageRotateCert) {
		scroll = append(scroll, anyui.ScrollToID("fingerprint-card"))
	}

	d.centeredSetupContainer(u, 460, func() {
		u.DockTop(spaceMD, 34, func() {
			u.RowFlex(spaceSM, 32,
				anyui.FlexItem{FixedDp: 96, Fn: func() {
					if uiButton(u, "back", tr.Back, btnGhost, pending,
						anyui.Icon(svgChevronLeft), anyui.Height(30), anyui.Padding(6)) {
						d.navigateBack()
					}
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {}},
			)
		}, func() {
			u.ScrollView(string(page), func() {
				u.Column(spaceMD, func() {
					blocked := pending
					switch page {
					case pageKey:
						// Importing an additional key works while connected without dropping the active tunnel.
						if !pending && (d.state.Task != "" || d.state.Phase == "stopping") {
							uiCallout(u, calloutInfo, "", tr.HostBlockedWait, "")
							blocked = true
						}
					case pageHost, pageHostChoice, pageRemove, pageRevoke, pageRotateCert:
						blocked = d.setupBlocked(u, pending)
					}
					switch page {
					case pageChoose:
						uiPageHeader(u, tr.ChooseTitle, tr.ChooseSubtitle)
						d.drawChoices(u, pending)
					case pageKey:
						uiPageHeader(u, tr.KeyTitle, tr.KeySubtitle)
						d.drawAccessKey(u, blocked)
					case pageHost, pageRemove, pageRevoke, pageRotateCert:
						d.drawHost(u, page, blocked)
					case pageHostChoice:
						d.drawServerChoice(u, blocked)
					case pageDelete:
						d.drawDelete(u, pending || d.state.Task != "")
					case pageShare:
						d.drawShare(u)
					}
					if pending && d.state.Setup.Message != "" {
						uiCard(u, func() {
							u.RowCentered(spaceSM, 24, func() {
								if d.windowIsVisible() {
									u.Spinner("setup-pending", 15, anyui.TextColor(uiPalette.Accent))
								}
								u.Label(localizeBackendMessage(d.lang(), d.state.Setup.Message), anyui.FontSize(fontCaption),
									anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.WordWrap())
							})
						}, anyui.Padding(12), anyui.BorderColor(uiPalette.Border))
					} else if d.setup.message != "" {
						kind := calloutInfo
						if d.setup.messageIsErr {
							kind = calloutError
						}
						uiCallout(u, kind, "", localizeBackendMessage(d.lang(), d.setup.message), "")
					}
					if d.message != "" {
						kind := calloutInfo
						if d.messageIsErr {
							kind = calloutError
						}
						uiCallout(u, kind, "", localizeBackendMessage(d.lang(), d.message), "")
					}
				})
			}, scroll...)
		})
	})
}

func (d *desktop) setupBlocked(u *anyui.UI, pending bool) bool {
	tr := d.tr()
	if pending {
		return true
	}
	if d.state.CanStop && !d.setup.shareOnly && d.page != pageRotateCert {
		uiCallout(u, calloutWarning, "", tr.HostBlockedStopHint, "")
		if uiButton(u, "stop-for-setup", tr.HostBlockedStopBtn, btnSecondary, false,
			anyui.FillWidth(), anyui.Height(btnHeightMD), anyui.Icon(svgPower)) {
			d.controller.stop()
			d.refreshStatus()
		}
		return true
	}
	if d.state.Task != "" || d.state.Phase == "stopping" {
		uiCallout(u, calloutInfo, "", tr.HostBlockedWait, "")
		return true
	}
	return false
}

func (d *desktop) drawDelete(u *anyui.UI, blocked bool) {
	tr := d.tr()
	uiPageHeader(u, tr.DeleteTitle, "")
	uiCallout(u, calloutError, "", tr.DeleteDesc, "")
	u.Spacer(spaceXS)
	u.RowFlex(spaceSM, btnHeightLG,
		anyui.FlexItem{Weight: 1, Fn: func() {
			if uiButton(u, "cancel-delete", tr.Cancel, btnSecondary, blocked, anyui.FillWidth(), anyui.Height(btnHeightLG)) {
				d.navigateBack()
			}
		}},
		anyui.FlexItem{Weight: 1, Fn: func() {
			if uiButton(u, "confirm-delete", tr.DeleteConfirmBtn, btnDanger, blocked,
				anyui.FillWidth(), anyui.Height(btnHeightLG), anyui.Icon(svgTrash)) {
				d.submitSetup(d.controller.forgetConnection)
			}
		}},
	)
}

func (d *desktop) drawServerChoice(u *anyui.UI, blocked bool) {
	tr := d.tr()
	s := &d.setup
	if s.installation == nil {
		return
	}
	action := func(name string) {
		d.submitSetup(func() (uint64, error) {
			request, err := s.hostRequest(true, d.tr())
			if err != nil {
				return 0, err
			}
			if name == "recover" {
				installation := *s.installation
				request.RelayPort = installation.Port
				return d.controller.runProfileSetup("Восстанавливаем установку…", setupWhileIdle, func(ctx context.Context, _ config, _, _ string) (setupStatus, *storedAccess, error) {
					raw, err := runSelfHostCommand(ctx, request, "recover", installation.CertificateSHA256)
					if err != nil {
						return setupStatus{}, nil, err
					}
					current, err := readSelfHostInstallation(request, raw)
					return setupStatus{Installation: &current}, nil, err
				})
			}
			id, err := d.controller.connectSelfHostNamed(request, *s.installation, name, s.shareOnly, s.profileName)
			if err == nil {
				s.connectWhenReady = !s.shareOnly
			}
			return id, err
		})
	}
	if !s.shareOnly {
		uiStepBar(u, 2, []string{tr.HostStepServer, tr.HostStepVerify, tr.HostStepInstall})
	}

	if s.installation.Kind == "pending" {
		uiHint(u, d.updateCopy("Предыдущая операция прервана. Можно восстановить предыдущее состояние VPS из локальной копии сервера.", "An operation was interrupted. Restore the previous installation from the server backup."))
		if uiButton(u, "recover-server", d.updateCopy("Восстановить VPS", "Restore VPS"), btnPrimary, blocked, anyui.FillWidth()) {
			action("recover")
		}
		return
	}
	if len(embeddedSNI) > 0 && !s.shareOnly {
		uiGroupedSettingRow(u, "install-sni", d.updateCopy("Установить SNI-релей", "Install SNI relay"), d.updateCopy("Для HTTPS из списка DNS. Использует тот же номер порта по TCP.", "HTTPS for the DNS list uses the same port number over TCP."), &s.installSNI, blocked, "")
	}
	if s.installation.Kind != "managed" || s.installSNI {
		caption := d.updateCopy("Открыть UDP-порт для всех IPv4", "Open UDP port to all IPv4 clients")
		if s.installSNI {
			caption = d.updateCopy("Открыть TCP и UDP для всех IPv4", "Open TCP and UDP to all IPv4 clients")
			if s.installation.Kind == "managed" {
				caption = d.updateCopy("Открыть TCP-порт для всех IPv4", "Open TCP port to all IPv4 clients")
			}
		}
		uiGroupedSettingRow(u, "firewall-policy",
			caption,
			d.updateCopy("Если выключено, настройте firewall вручную.", "If off, configure the firewall manually."), &s.openFirewall, blocked, "")
	}
	if s.shareOnly {
		uiPageHeader(u, tr.ChoiceShareTitle, "")
		if s.installation.Kind == "managed" {
			d.drawServerEndpointPill(u, net.JoinHostPort(s.installation.IP, strconv.Itoa(s.installation.Port)))
			if uiButton(u, "attach-share", tr.ChoiceShareAttach, btnPrimary, blocked,
				anyui.FillWidth(), anyui.Height(btnHeightLG)) {
				action("attach")
			}
		} else {
			uiCard(u, func() {
				u.Column(spaceSM, func() {
					uiHint(u, tr.ChoiceShareDesc)
					uiField(u, "share-relay-port", tr.ChoiceFreeUDP, "9443", &s.relayPort, anyui.Mono(), anyui.ReadOnly(blocked))
				})
			}, anyui.BorderColor(uiPalette.Border))
			if uiButton(u, "install-share", tr.ChoiceShareInstall, btnPrimary, blocked,
				anyui.FillWidth(), anyui.Height(btnHeightLG)) {
				action("install")
			}
		}
		return
	}

	switch s.installation.Kind {
	case "managed":
		uiPageHeader(u, tr.ChoiceManagedTitle, "")
		d.drawServerEndpointPill(u, net.JoinHostPort(s.installation.IP, strconv.Itoa(s.installation.Port)))
		if uiButton(u, "attach-server", tr.ChoiceAttachCurrent, btnPrimary, blocked,
			anyui.FillWidth(), anyui.Height(btnHeightLG)) {
			action("attach")
		}
		uiCard(u, func() {
			u.Column(spaceSM, func() {
				uiCallout(u, calloutWarning, "", tr.ChoiceReinstallNote, "")
				uiField(u, "confirm-reinstall", tr.ChoiceReinstallField, tr.ConfirmReinstallWord, &s.confirm, anyui.ReadOnly(blocked))
				if uiButton(u, "reinstall-server", tr.ChoiceReinstallBtn, btnDanger,
					blocked || !isReinstallConfirmation(s.confirm),
					anyui.FillWidth(), anyui.Height(btnHeightLG)) {
					action("reinstall")
				}
			})
		}, anyui.BorderColor(uiPalette.Border))
	case "legacy":
		uiPageHeader(u, tr.ChoiceLegacyTitle, tr.ChoiceLegacyDesc)
		if uiButton(u, "attach-legacy", tr.ChoiceAttachCurrent, btnPrimary, blocked,
			anyui.FillWidth(), anyui.Height(btnHeightLG)) {
			action("attach")
		}
		uiCard(u, func() {
			u.Column(spaceSM, func() {
				uiField(u, "new-relay-port", tr.HostRelayPort, "9443", &s.relayPort, anyui.Mono(), anyui.ReadOnly(blocked))
				if uiButton(u, "install-alongside", tr.ChoiceInstallBeside, btnSecondary, blocked,
					anyui.FillWidth(), anyui.Height(btnHeightLG)) {
					action("install")
				}
			})
		}, anyui.BorderColor(uiPalette.Border))
	default:
		uiPageHeader(u, tr.ChoiceFreshTitle, "")
		d.drawServerEndpointPill(u, net.JoinHostPort(s.installation.IP, s.relayPort))
		if uiButton(u, "install-server", tr.ChoiceFreshBtn, btnPrimary, blocked,
			anyui.FillWidth(), anyui.Height(btnHeightLG)) {
			action("install")
		}
	}
}

func (d *desktop) drawServerEndpointPill(u *anyui.UI, addr string) {
	uiCard(u, func() {
		u.RowCentered(spaceSM, 22, func() {
			u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
				sz := u.Scale(14).Int()
				c.DrawSVG(svgServer, area.X, area.Y+(area.H-sz)/2, sz, uiPalette.Accent)
			}, anyui.Width(16), anyui.Height(22))
			u.Label(addr, anyui.FontSize(fontBody), anyui.Mono(), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary))
		})
	}, anyui.Padding(10), anyui.Radius(radiusSM), anyui.BorderColor(uiPalette.Border))
}

func (d *desktop) drawShare(u *anyui.UI) {
	tr := d.tr()
	uiPageHeader(u, tr.ShareTitle, "")
	if d.view.CanPrepareShare {
		uiCallout(u, calloutInfo, "", tr.SharePrepareHint, "")
	}
	if uiButton(u, "generate-share", tr.ShareGenerateBtn, btnPrimary, false,
		anyui.FillWidth(), anyui.Height(btnHeightLG), anyui.Icon(svgKey)) {
		if d.view.CanPrepareShare {
			d.openSetup(pageHost)
			d.setup.shareOnly = true
			d.setup.ip, d.setup.relayPort = d.draft.DoHIP, "9443"
		} else {
			d.generateShare()
		}
	}
	if d.view.CanShare && d.draft.AccessID != "" {
		uiHint(u, d.updateCopy("Общий ключ действует для всех его получателей. Персональный ключ можно отозвать отдельно. Ключи содержат пароль и списки доменов.", "A shared key is valid for everyone who receives it. Individual keys can be revoked separately. Keys contain credentials and routing lists."))
		if d.setup.guestSummary != "" {
			uiHint(u, d.updateCopy("Имя гостя и срок действия. Знак ∞ означает бессрочный ключ.", "Guest ID and expiry. ∞ means no expiry."))
			u.TextArea("guest-list", &d.setup.guestSummary, "", anyui.FillWidth(), anyui.ReadOnly(true), anyui.Mono(), anyui.Height(100))
		}
		for _, act := range []string{"issue", "drop", "list-guests", "prune-expired"} {
			label := d.updateCopy("Создать персональный ключ", "Create individual key")
			if act == "drop" {
				label = d.updateCopy("Отозвать персональный ключ", "Revoke individual key")
			}
			if act == "list-guests" {
				label = d.updateCopy("Список гостей и сроки", "Guest list and expiration")
			}
			if act == "prune-expired" {
				label = d.updateCopy("Отозвать просроченные ключи", "Revoke expired keys")
			}
			if uiButton(u, "guest-"+act, label, btnSecondary, false, anyui.FillWidth()) {
				d.openSetup(pageRevoke)
				d.setup.guestAction = act
			}
		}
		if uiButton(u, "revoke-share", tr.ShareRevokeBtn, btnDanger, false,
			anyui.FillWidth(), anyui.Height(btnHeightMD), anyui.Icon(svgKey)) {
			d.openSetup(pageRevoke)
		}
	}
	if d.shareKey == "" {
		return
	}
	uiCard(u, func() {
		u.Column(spaceSM, func() {
			uiHint(u, tr.ShareImportHint)
			preview := d.shareKey
			if len(preview) > 42 {
				preview = preview[:28] + "…" + preview[len(preview)-10:]
			}
			u.Card(func() {
				u.Label(preview, anyui.Mono(), anyui.FontSize(fontCaption),
					anyui.TextColor(uiPalette.TextSecondary), anyui.FillWidth(), anyui.Ellipsis())
			}, anyui.FillWidth(), anyui.Height(34), anyui.Padding(8), anyui.Radius(radiusSM),
				anyui.Bg(uiPalette.BgRecessed), anyui.BorderColor(uiPalette.Border))
			u.RowFlex(spaceSM, btnHeightMD,
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "copy-share", tr.ShareCopyBtn, btnPrimary, false,
						anyui.FillWidth(), anyui.Height(btnHeightMD), anyui.Icon(svgCopy)) {
						d.copySensitiveText(u, d.shareKey, tr.CopiedKey, tr.ClipboardError)
					}
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "save-share", tr.ShareSaveFileBtn, btnSecondary, d.dialogOpen.Load(),
						anyui.FillWidth(), anyui.Height(btnHeightMD), anyui.Icon(svgFile)) {
						win := u.Window()
						title := tr.ShareSaveFileBtn
						savedMsg := tr.ShareSavedMsg
						keySnapshot := d.shareKey
						originPage := d.page
						d.runDialogAsync(func() {
							path, selected, err := anyui.SaveFileDialog(anyui.FileDialogOptions{
								Owner: win, Title: title, DefaultName: "NetBridge.netbridge",
								Filters: []anyui.FileFilter{{Name: "NetBridge", Pattern: "*.netbridge"}},
							})
							if selected && err == nil {
								err = os.WriteFile(path, []byte(keySnapshot+"\n"), 0600)
							}
							if !selected && err == nil {
								return
							}
							d.dispatchUI(func() {
								if d.page != originPage {
									return
								}
								if err != nil {
									d.setup.message = err.Error()
									d.setup.messageIsErr = true
									return
								}
								d.setup.message = savedMsg
								d.setup.messageIsErr = false
							})
						})
					}
				}},
			)
		})
	}, anyui.BorderColor(uiPalette.Border))
}

func (d *desktop) drawChoices(u *anyui.UI, pending bool) {
	tr := d.tr()
	if d.drawOptionCard(u, "choose-key", svgKey, tr.ChooseKeyTitle, tr.ChooseKeyDesc, true, pending) {
		d.openSetup(pageKey)
	}
	if d.drawOptionCard(u, "choose-host", svgServer, tr.ChooseHostTitle, tr.ChooseHostDesc, false, pending) {
		d.openSetup(pageHost)
	}
}

func (d *desktop) drawOptionCard(u *anyui.UI, id, iconSVG, title, desc string, primary, disabled bool) bool {
	clicked := false
	bg := uiPalette.BgSecondary
	hoverBg := uiPalette.BgElevated
	border := uiPalette.Border
	hoverBorder := uiPalette.BorderHover
	iconBg := uiPalette.BgInteractive
	iconFg := uiPalette.TextSecondary
	if primary {
		iconBg = uiPalette.AccentSoft
		iconFg = uiPalette.Accent
	}
	const cardH anyui.Dp = 82

	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		box := dpRectFromPx(u, area)
		u.LayoutRect(box, func() {
			if u.Button(id, "",
				anyui.FillWidth(), anyui.Height(cardH), anyui.Radius(radiusMD), anyui.Padding(0),
				anyui.Bg(bg), anyui.HoverBg(hoverBg),
				anyui.BorderColor(border), anyui.HoverBorderColor(hoverBorder),
				anyui.FocusBorderColor(border), anyui.Disabled(disabled)) {
				clicked = true
				u.SetFocus("")
			}
		})
		badgeSz := u.Scale(40).Int()
		badge := anyui.Rect{X: area.X + u.Scale(14).Int(), Y: area.Y + (area.H-badgeSz)/2, W: badgeSz, H: badgeSz}
		c.FillRoundedRect(badge, u.ScaleF(radiusSM), iconBg)
		icSz := u.Scale(18).Int()
		c.DrawSVG(iconSVG, badge.X+(badge.W-icSz)/2, badge.Y+(badge.H-icSz)/2, icSz, iconFg)

		arrSz := u.Scale(14).Int()
		c.DrawSVG(svgChevronRight, area.X+area.W-u.Scale(26).Int(), area.Y+(area.H-arrSz)/2, arrSz, uiPalette.TextMuted)

		txtBox := anyui.Rect{X: box.X + 66, Y: box.Y + 14, W: max(box.W-102, 40), H: box.H - 28}
		u.LayoutRect(txtBox, func() {
			u.Column(4, func() {
				u.Label(title, anyui.FontSize(fontSubheading), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.Ellipsis())
				u.Label(desc, anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextSecondary), anyui.FillWidth(), anyui.WordWrap())
			})
		})
	}, anyui.FillWidth(), anyui.Height(cardH))
	return clicked
}

func (d *desktop) drawAccessKey(u *anyui.UI, pending bool) {
	tr := d.tr()
	s := &d.setup
	submitKey := func() {
		d.submitSetup(func() (uint64, error) {
			name := strings.TrimSpace(s.profileName)
			if name == "" {
				return 0, errors.New(tr.ProfileNameRequired)
			}
			key := strings.TrimSpace(s.key)
			if len(key) > inviteTextLimit {
				return 0, errors.New(tr.KeyTooLarge)
			}
			if s.reviewed != key {
				access, err := decodeAccessKey(key)
				if err != nil {
					return 0, err
				}
				if s.connectionOnly {
					access.DNSDomains, access.ProxyDomains = "", ""
				}
				rules, err := reviewInvitation(access)
				if err != nil {
					return 0, err
				}
				s.reviewed = key
				s.reviewRoutes = strings.Join(rules, "\n")
				fingerprint := sha256.Sum256([]byte(access.Server.Certificate))
				peek := strings.Join(rules[:min(5, len(rules))], ", ")
				extra := ""
				if access.ExpiresAt != "" {
					extra += fmt.Sprintf(d.updateCopy(" · До %s", " · Expires %s"), access.ExpiresAt[:min(10, len(access.ExpiresAt))])
				}
				if access.MaxUpMbps > 0 || access.MaxDownMbps > 0 {
					extra += fmt.Sprintf(d.updateCopy(" · Лимит %d/%d Мбит/с", " · Cap %d/%d Mbps"), access.MaxUpMbps, access.MaxDownMbps)
				}
				s.message = fmt.Sprintf(d.updateCopy("Сервер %s:%d · SHA-256 PEM %x%s · %d правил, включая поддомены (%s). Сверьте отпечаток с владельцем. Сервер увидит адреса назначения. Подтвердите доверие для проверки и импорта.", "Server %s:%d · PEM SHA-256 %x%s · %d rules including subdomains (%s). Verify the fingerprint with the owner. The server sees destinations. Confirm trust to test and import."), access.Server.Server, access.Server.Port, fingerprint, extra, len(rules), peek)
				return 0, nil
			}
			id, err := d.controller.importInvitation(name, key, s.connectionOnly)
			if err == nil {
				s.key = ""
				s.showKey = false
				d.credScopeGen++
				s.reviewed = ""
				s.connectWhenReady = false
			}
			return id, err
		})
	}

	uiCard(u, func() {
		u.Column(spaceSM, func() {
			if uiField(u, "profile-name", tr.ProfileNameLabel, tr.ProfileNamePlaceholder, &s.profileName,
				anyui.Disabled(pending)) {
				s.reviewed = ""
				s.message = ""
				s.messageIsErr = false
			}
			u.IDScope(fmt.Sprintf("cred-%d", d.credScopeGen), func() {
				if uiField(u, "access-key", tr.KeyFieldLabel, "netbridge://v1/…", &s.key,
					anyui.Password(), anyui.PasswordToggle(&s.showKey), anyui.Disabled(pending),
					anyui.OnSubmit(func() {
						if !pending {
							submitKey()
						}
					})) {
					s.reviewed = ""
					s.message = ""
					s.messageIsErr = false
				}
			})
			u.RowFlex(spaceSM, btnHeightMD,
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "paste-key", tr.KeyPaste, btnSecondary, pending,
						anyui.FillWidth(), anyui.Icon(svgClipboard)) {
						key, err := clipboardAccessKey()
						d.fillAccessKey(key, err)
					}
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "key-file", tr.KeyOpenFile, btnSecondary, pending || d.dialogOpen.Load(),
						anyui.FillWidth(), anyui.Icon(svgFile)) {
						win := u.Window()
						title := tr.KeyOpenFile
						trCopy := *tr
						originPage := d.page
						d.runDialogAsync(func() {
							key, selected, err := readSetupFile(win, title, inviteTextLimit,
								[]anyui.FileFilter{{Name: "NetBridge", Pattern: "*.netbridge;*.txt"}, {Name: "*.*", Pattern: "*.*"}}, &trCopy)
							if !selected && err == nil {
								return
							}
							d.dispatchUI(func() {
								if d.page != originPage {
									return
								}
								d.fillAccessKey(key, err)
							})
						})
					}
				}},
			)
		})
	}, anyui.BorderColor(uiPalette.Border))

	if uiSettingRow(u, "connection-only", d.updateCopy("Только подключение", "Connection only"), d.updateCopy("Не импортировать маршруты гостевого ключа.", "Ignore all routes supplied by the guest key."), &s.connectionOnly, pending, "") {
		s.reviewed, s.message = "", ""
	}
	label := d.updateCopy("Проверить содержимое ключа", "Review invitation")
	if s.reviewed != "" && s.reviewed == strings.TrimSpace(s.key) {
		if s.reviewRoutes != "" {
			u.Label(d.updateCopy("Все поддомены тоже попадут на VPS, включая чужие сайты на общих платформах.", "All subdomains are included, even other sites on shared platforms."), anyui.WordWrap(), anyui.FillWidth(), anyui.FontSize(fontCaption))
			u.TextArea("review-routes", &s.reviewRoutes, "", anyui.FillWidth(), anyui.Height(96), anyui.ReadOnly(true), anyui.Mono(), anyui.FontSize(fontMicro))
		}
		label = d.updateCopy("Доверяю серверу, импортировать", "Trust server and import")
	}
	if d.state.Task == "setup" {
		label = tr.KeyChecking
	}
	if uiButton(u, "import-key", label, btnPrimary, pending,
		anyui.FillWidth(), anyui.Height(btnHeightLG), anyui.FontSize(fontSubheading)) {
		submitKey()
	}
}

func (d *desktop) fillAccessKey(key string, err error) {
	tr := d.tr()
	s := &d.setup
	if err != nil {
		s.message = err.Error()
		s.messageIsErr = true
		return
	}
	key = strings.TrimSpace(key)
	if !strings.HasPrefix(key, accessKeyPrefix) || len(key) > inviteTextLimit {
		s.message = tr.KeyInvalid
		s.messageIsErr = true
		return
	}
	s.key = key
	s.reviewed = ""
	s.message = tr.KeyReady
	s.messageIsErr = false
}

func (d *desktop) drawHost(u *anyui.UI, page desktopPage, pending bool) {
	tr := d.tr()
	s := &d.setup

	stepIdx := 0
	if s.fingerprint != "" {
		stepIdx = 1
	}
	switch page {
	case pageRemove:
		uiStepBar(u, stepIdx, []string{tr.HostStepServer, tr.HostStepVerify})
		uiPageHeader(u, tr.HostRemoveTitle, tr.HostRemoveSubtitle)
	case pageRevoke:
		uiStepBar(u, stepIdx, []string{tr.HostStepServer, tr.HostStepVerify})
		if s.guestAction == "" {
			uiPageHeader(u, tr.HostRevokeTitle, tr.HostRevokeSubtitle)
		} else if s.guestAction == "list-guests" {
			uiPageHeader(u, d.updateCopy("Список гостей", "Guest list"), d.updateCopy("Чтение через SSH без перезапуска реле.", "Read via SSH without restarting the relay."))
		} else if s.guestAction == "prune-expired" {
			uiPageHeader(u, d.updateCopy("Отозвать просроченные ключи", "Revoke expired keys"), d.updateCopy("Если есть просроченные ключи, реле перезапустится и прервёт соединения.", "Revoking expired keys restarts the relay and interrupts connections."))
		} else {
			label := d.updateCopy("Создать персональный ключ", "Create individual key")
			if s.guestAction == "drop" {
				label = d.updateCopy("Отозвать персональный ключ", "Revoke individual key")
			}
			uiPageHeader(u, label, d.updateCopy("Сохраните имя гостя для отзыва. Перезапуск реле прервёт текущие соединения.", "Keep the guest ID for revocation. Restarting the relay will interrupt active connections."))
			uiField(u, "guest-id", d.updateCopy("Имя гостя", "Guest ID"), "alex-1", &s.guest, anyui.ReadOnly(pending))
			if s.guestAction == "issue" {
				u.RowFlex(spaceSM, 58,
					anyui.FlexItem{Weight: 1, Fn: func() {
						uiField(u, "guest-days", d.updateCopy("Срок (дней, 0 = бессрочно)", "Valid days (0 = none)"), "30", &s.guestExpiresDays, anyui.Mono(), anyui.ReadOnly(pending))
					}},
					anyui.FlexItem{Weight: 1, Fn: func() {
						uiField(u, "guest-mbps", d.updateCopy("Лимит клиента, Мбит/с", "Client speed cap (Mbps)"), "", &s.guestMaxMbps, anyui.Mono(), anyui.ReadOnly(pending))
					}},
				)
			}
		}
	case pageRotateCert:
		uiStepBar(u, stepIdx, []string{tr.HostStepServer, tr.HostStepVerify})
		uiPageHeader(u, tr.HostRotateCertTitle, tr.HostRotateCertSubtitle)
	default:
		if s.shareOnly {
			uiStepBar(u, stepIdx, []string{tr.HostStepServer, tr.HostStepVerify})
			uiPageHeader(u, tr.HostShareTitle, "")
		} else {
			uiStepBar(u, stepIdx, []string{tr.HostStepServer, tr.HostStepVerify, tr.HostStepInstall})
			uiPageHeader(u, tr.HostTitle, tr.HostSubtitle)
		}
	}

	uiCard(u, func() {
		u.Column(spaceSM, func() {
			if !s.shareOnly && page == pageHost {
				uiField(u, "host-profile-name", tr.ProfileNameLabel, tr.ProfileNameOptionalPh, &s.profileName,
					anyui.ReadOnly(pending))
			}
			if uiField(u, "ssh-ip", tr.HostIP, tr.HostIPPlaceholder, &s.ip,
				anyui.Mono(), anyui.ReadOnly(page != pageHost || pending || s.shareOnly)) {
				s.clearTrust()
			}
			uiField(u, "ssh-user", tr.HostUser, "root", &s.user, anyui.Mono(), anyui.ReadOnly(pending))
			u.RowFlex(spaceSM, 58,
				anyui.FlexItem{Weight: 1, Fn: func() {
					u.Column(4, func() {
						if uiField(u, "ssh-port", tr.HostSSHPort, "22", &s.sshPort, anyui.Mono(), anyui.ReadOnly(pending)) {
							s.clearTrust()
						}
					})
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					u.Column(4, func() {
						uiField(u, "relay-port", tr.HostRelayPort, "9443", &s.relayPort,
							anyui.Mono(), anyui.ReadOnly(page != pageHost || pending))
					})
				}},
			)
		})
	}, anyui.BorderColor(uiPalette.Border))

	if s.fingerprint != "" {
		d.drawSSHCredentials(u, page, pending)
	}

	label := tr.HostVerifyBtn
	variant := btnPrimary
	actionDisabled := pending
	if s.fingerprint != "" {
		switch page {
		case pageRemove:
			label = tr.HostRemoveBtn
			variant = btnDanger
			actionDisabled = pending || !isRemoveConfirmation(s.confirm)
		case pageRevoke:
			label = tr.HostRevokeBtn
			if s.guestAction == "issue" {
				label = d.updateCopy("Создать ключ", "Create key")
			}
			if s.guestAction == "drop" {
				label = d.updateCopy("Отозвать ключ", "Revoke key")
			}
			variant = btnDanger
			if s.guestAction == "list-guests" {
				variant = btnPrimary
				label = d.updateCopy("Получить список", "Show guests")
			}
			if s.guestAction == "prune-expired" {
				label = d.updateCopy("Отозвать просроченные ключи", "Revoke expired keys")
			}
		case pageRotateCert:
			label = tr.HostRotateCertBtn
			variant = btnPrimary
		default:
			label = tr.HostDiscoverBtn
		}
	}
	if d.state.Task == "setup" {
		label = tr.HostRunningBtn
	}
	if uiButton(u, "ssh-action", label, variant, actionDisabled,
		anyui.FillWidth(), anyui.Height(btnHeightLG), anyui.FontSize(fontSubheading)) {
		d.submitSetup(d.runHostAction)
	}
}

func (d *desktop) drawSSHCredentials(u *anyui.UI, page desktopPage, pending bool) {
	tr := d.tr()
	s := &d.setup
	submitHost := func() {
		if !pending && (page != pageRemove || isRemoveConfirmation(s.confirm)) {
			d.submitSetup(d.runHostAction)
		}
	}
	u.Anchor("fingerprint-card")
	uiCard(u, func() {
		u.Column(spaceSM, func() {
			uiKicker(u, tr.HostKeyTitle)
			uiHint(u, tr.HostKeyHint)
			fingerprint := s.fingerprint
			u.RowFlex(spaceXS, 34,
				anyui.FlexItem{Weight: 1, Fn: func() {
					u.TextInput("fingerprint", &fingerprint, "",
						anyui.Mono(), anyui.ReadOnly(), anyui.FillWidth(), anyui.Height(34), anyui.FontSize(fontMicro),
						anyui.Bg(uiPalette.BgRecessed), anyui.BorderColor(uiPalette.Border))
				}},
				anyui.FlexItem{FixedDp: 34, Fn: func() {
					if uiIconButton(u, "copy-fingerprint", svgCopy, 34, false, false) {
						d.copyText(u, fingerprint, tr.CopiedFingerprint, tr.ClipboardError)
					}
					u.Tooltip(tr.Copy, u.CurrentArea())
				}},
			)
			uiDivider(u)
			if uiSettingRow(u, "ssh-key-auth", tr.HostAuthKeyToggle, "", &s.usePrivateKey, pending, "") {
				s.clearCredentials()
				d.credScopeGen++
			}
			u.IDScope(fmt.Sprintf("cred-%d", d.credScopeGen), func() {
				if s.usePrivateKey {
					d.drawPrivateKey(u, pending, submitHost)
				} else {
					uiField(u, "ssh-password", tr.HostPasswordLabel, "", &s.password,
						anyui.Password(), anyui.PasswordToggle(&s.showPassword), anyui.Disabled(pending),
						anyui.OnSubmit(submitHost))
				}
			})
			if page == pageRemove {
				uiDivider(u)
				uiField(u, "confirm-remove", tr.HostConfirmRemove, tr.ConfirmRemoveWord, &s.confirm,
					anyui.Disabled(pending), anyui.OnSubmit(submitHost))
			}
		})
	}, anyui.BorderColor(uiPalette.Border))
}

func (d *desktop) drawPrivateKey(u *anyui.UI, pending bool, onSubmit func()) {
	tr := d.tr()
	s := &d.setup
	if s.showPrivateKey {
		u.TextArea("ssh-private-key", &s.privateKey, tr.HostPrivateKeyPh,
			anyui.FillWidth(), anyui.Height(88), anyui.Mono(), anyui.FontSize(fontMicro),
			anyui.Bg(uiPalette.BgRecessed), anyui.BorderColor(uiPalette.Border),
			anyui.FocusBorderColor(uiPalette.BorderFocus),
			anyui.ReadOnly(pending), anyui.WordWrap())
	} else if s.privateKey != "" {
		uiCallout(u, calloutSuccess, "", tr.HostPrivateKeyLoaded, "")
	}
	u.RowFlex(spaceXS, btnHeightMD,
		anyui.FlexItem{Weight: 1, Fn: func() {
			if uiButton(u, "paste-ssh-key", tr.KeyPaste, btnSecondary, pending,
				anyui.FillWidth(), anyui.FontSize(fontCaption), anyui.Padding(6)) {
				key, err := clipboardText(privateKeyLimit + 1)
				d.fillPrivateKey(key, err)
			}
		}},
		anyui.FlexItem{Weight: 1, Fn: func() {
			if uiButton(u, "ssh-key-file", tr.KeyOpenFile, btnSecondary, pending || d.dialogOpen.Load(),
				anyui.FillWidth(), anyui.FontSize(fontCaption), anyui.Padding(6)) {
				win := u.Window()
				title := tr.KeyOpenFile
				trCopy := *tr
				originPage := d.page
				d.runDialogAsync(func() {
					key, selected, err := readSetupFile(win, title, privateKeyLimit, nil, &trCopy)
					if !selected && err == nil {
						return
					}
					d.dispatchUI(func() {
						if d.page != originPage {
							return
						}
						d.fillPrivateKey(key, err)
					})
				})
			}
		}},
		anyui.FlexItem{FixedDp: 82, Fn: func() {
			visibility := tr.HostShow
			if s.showPrivateKey {
				visibility = tr.HostHide
			}
			if uiButton(u, "show-ssh-key", visibility, btnSecondary, pending,
				anyui.FillWidth(), anyui.FontSize(fontCaption), anyui.Padding(6)) {
				s.showPrivateKey = !s.showPrivateKey
			}
		}},
	)
	uiField(u, "ssh-passphrase", tr.HostPassphraseLabel, "", &s.passphrase,
		anyui.Password(), anyui.Disabled(pending), anyui.OnSubmit(onSubmit))
}

func (d *desktop) fillPrivateKey(key string, err error) {
	tr := d.tr()
	d.setup.message = ""
	d.setup.messageIsErr = false
	switch {
	case err != nil:
		d.setup.message = err.Error()
		d.setup.messageIsErr = true
	case len(key) > privateKeyLimit || strings.TrimSpace(key) == "":
		d.setup.message = tr.ErrSSHKeySize
		d.setup.messageIsErr = true
	default:
		d.setup.privateKey = strings.TrimSpace(key)
	}
}

func (s *setupForm) clearCredentials() {
	s.password, s.privateKey, s.passphrase = "", "", ""
	s.showPassword, s.showPrivateKey = false, false
}

func (s *setupForm) clearTrust() {
	s.fingerprint, s.confirm, s.reviewed, s.message = "", "", "", ""
	s.messageIsErr = false
	s.clearCredentials()
}

func (d *desktop) submitSetup(action func() (uint64, error)) {
	if d.state.Task == "setup" {
		return
	}
	d.setup.message = ""
	d.setup.messageIsErr = false
	id, err := action()
	if err != nil {
		d.setup.message = err.Error()
		d.setup.messageIsErr = true
		if d.isMainShellPage() {
			d.message = err.Error()
			d.messageIsErr = true
			d.showToast(localizeBackendMessage(d.lang(), err.Error()), calloutError, 0)
		}
		d.events.add(anyui.LogError, localizeBackendMessage(d.lang(), err.Error()))
		return
	}
	d.setup.task = id
	d.refreshStatus()
}

func (s *setupForm) hostRequest(credentials bool, tr *uiStrings) (selfHostRequest, error) {
	if tr == nil {
		tr = &stringsRU
	}
	sshPort, _ := strconv.Atoi(strings.TrimSpace(s.sshPort))
	relayPort, _ := strconv.Atoi(strings.TrimSpace(s.relayPort))
	request := selfHostRequest{
		IP: strings.TrimSpace(s.ip), User: strings.TrimSpace(s.user), SSHPort: sshPort, RelayPort: relayPort,
		InstallSNI: s.installSNI, OpenFirewall: s.openFirewall, Fingerprint: s.fingerprint, Confirm: strings.TrimSpace(s.confirm),
	}
	if _, err := request.address(); err != nil {
		return selfHostRequest{}, err
	}
	if request.User == "" || len(request.User) > 64 || relayPort < 1 || relayPort > 65535 {
		return selfHostRequest{}, errors.New(tr.ErrSSHUserPort)
	}
	if !credentials {
		return request, nil
	}
	if s.usePrivateKey {
		request.PrivateKey, request.Passphrase = strings.TrimSpace(s.privateKey), s.passphrase
		if request.PrivateKey == "" || len(request.PrivateKey) > privateKeyLimit {
			return selfHostRequest{}, errors.New(tr.ErrSSHKeyRequired)
		}
	} else {
		request.Password = s.password
		if request.Password == "" || len(request.Password) > 1024 {
			return selfHostRequest{}, errors.New(tr.ErrSSHPasswordRequired)
		}
	}
	return request, nil
}

func (d *desktop) runHostAction() (uint64, error) {
	s := &d.setup
	request, err := s.hostRequest(s.fingerprint != "", d.tr())
	if err != nil {
		return 0, err
	}
	if request.Fingerprint == "" {
		return d.controller.inspectSelfHost(request, s.shareOnly || d.page == pageRotateCert)
	}
	switch d.page {
	case pageRemove:
		id, err := d.controller.removeSelfHost(request)
		if err == nil {
			s.clearCredentials()
		}
		return id, err
	case pageRevoke:
		request.GuestAction, request.Guest = s.guestAction, strings.TrimSpace(s.guest)
		if s.guestAction == "issue" {
			daysStr := strings.TrimSpace(s.guestExpiresDays)
			if daysStr == "" {
				request.GuestExpiresDays = 30
			} else {
				days, convErr := strconv.Atoi(daysStr)
				if convErr != nil || days < 0 || days > 365 {
					return 0, errors.New(d.updateCopy("укажите срок действия от 0 до 365 дней", "enter an expiration from 0 to 365 days"))
				}
				request.GuestExpiresDays = days
			}
			if capStr := strings.TrimSpace(s.guestMaxMbps); capStr != "" {
				capVal, convErr := strconv.Atoi(capStr)
				if convErr != nil || capVal < 1 || capVal > 100000 {
					return 0, errors.New(d.updateCopy("укажите лимит скорости от 1 до 100000 Мбит/с", "enter a bandwidth cap from 1 to 100000 Mbps"))
				}
				request.GuestMaxUpMbps = capVal
				request.GuestMaxDownMbps = capVal
			}
		}
		id, err := d.controller.revokeSelfHostFriend(request)
		if err == nil {
			s.clearCredentials()
		}
		return id, err
	case pageRotateCert:
		id, err := d.controller.rotateSelfHostCert(request)
		if err == nil {
			s.clearCredentials()
		}
		return id, err
	default:
		return d.controller.discoverSelfHost(request, s.shareOnly)
	}
}

func (d *desktop) finishSetup() {
	result := d.state.Setup
	if d.setup.task == 0 || result.ID != d.setup.task || d.state.Task == "setup" {
		return
	}
	d.setup.task = 0
	d.setup.message = result.Message
	d.setup.messageIsErr = false
	var firewallHint string
	if result.manualFirewallPort != 0 {
		firewallHint = fmt.Sprintf(d.tr().ManualFirewallHint, result.manualFirewallPort)
	}
	if result.sniWarningPort != 0 {
		hint := d.updateCopy("SNI-релей недоступен. Проверьте службу и TCP/%d на VPS. Пока используется Hysteria 2.", "SNI relay unavailable. Check the service and TCP/%d on the VPS. Using Hysteria 2 for now.")
		firewallHint = strings.TrimSpace(firewallHint + " " + fmt.Sprintf(hint, result.sniWarningPort))
	}
	if result.Error != "" {
		msg := result.Error
		if firewallHint != "" {
			msg += " " + firewallHint
		}
		d.setup.message = msg
		d.setup.messageIsErr = true
		if d.isMainShellPage() {
			d.message = msg
			d.messageIsErr = true
			d.showToast(localizeBackendMessage(d.lang(), msg), calloutError, 0)
		}
		d.setup.connectWhenReady = false
		d.setup.clearCredentials()
		d.credScopeGen++
		return
	}
	if result.Fingerprint != "" {
		d.setup.fingerprint = result.Fingerprint
	}
	if result.Installation != nil {
		d.setup.installation = result.Installation
		if result.Installation.Kind == "legacy" && d.setup.relayPort == "443" {
			d.setup.relayPort = "9443"
		}
		d.page = pageHostChoice
	}
	if !result.Complete {
		return
	}
	if err := d.loadProfile(); err != nil {
		d.setup.message = err.Error()
		d.setup.messageIsErr = true
		return
	}
	if result.shareOnly {
		shareMsg := result.Message
		d.resetSetup()
		d.page = pageShare
		if result.personal {
			d.shareKey = result.personalKey
			d.setup.guestSummary = result.guestSummary
			d.controller.mu.Lock()
			if d.controller.state.Setup.ID == result.ID {
				d.controller.state.Setup.personalKey = ""
				d.controller.state.Setup.guestSummary = ""
			}
			d.controller.mu.Unlock()
			d.state.Setup.personalKey = ""
			d.state.Setup.guestSummary = ""
		} else {
			d.generateShare()
		}
		if !d.setup.messageIsErr && shareMsg != "" {
			d.setup.message = shareMsg
			if result.unverified {
				d.setup.messageIsErr = true
			}
		}
		if firewallHint != "" {
			d.firewallHint = firewallHint
			d.events.add(anyui.LogWarn, firewallHint)
			if !d.setup.messageIsErr {
				d.setup.message += " " + firewallHint
			}
		}
		return
	}
	if result.deleteProfileID != "" {
		d.resetSetup()
		if d.view.NeedsSetup {
			d.home()
		} else {
			d.setPage(pageServer)
		}
		return
	}
	if result.keepActive {
		ret := d.setup.returnPage
		d.resetSetup()
		if ret != "" {
			d.setPage(ret)
		} else {
			d.setPage(pageServer)
		}
		return
	}
	connect := d.setup.connectWhenReady && !result.unverified
	message := result.Message
	if firewallHint != "" {
		d.firewallHint = firewallHint
		d.events.add(anyui.LogWarn, firewallHint)
		message = strings.TrimSpace(message + " " + firewallHint)
	}
	d.resetSetup()
	d.home()
	d.message = message
	d.messageIsErr = result.unverified
	if message != "" {
		level := calloutSuccess
		if result.unverified {
			level = calloutWarning
		}
		d.showToast(localizeBackendMessage(d.lang(), message), level, 0)
	}
	if connect && !d.view.NeedsSetup {
		d.perform(d.controller.startSaved)
	}
}

func (d *desktop) generateShare() {
	tr := d.tr()
	d.setup.message = ""
	d.setup.messageIsErr = false
	d.shareKey = ""
	key, err := d.controller.shareAccessKey()
	if err != nil {
		d.setup.message = err.Error()
		d.setup.messageIsErr = true
		return
	}
	d.shareKey = key
	d.setup.message = tr.ShareReadyMsg
}

func readSetupFile(owner *anyui.Window, title string, limit int, filters []anyui.FileFilter, tr *uiStrings) (string, bool, error) {
	if tr == nil {
		tr = &stringsRU
	}
	path, selected, err := anyui.OpenFileDialog(anyui.FileDialogOptions{Owner: owner, Title: title, Filters: filters})
	if err != nil || !selected {
		return "", selected, err
	}
	file, err := os.Open(path)
	if err != nil {
		return "", true, fmt.Errorf(tr.ErrOpenKeyFileFmt, err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return "", true, fmt.Errorf(tr.ErrReadKeyFileFmt, err)
	}
	if len(data) > limit {
		return "", true, errors.New(tr.ErrKeyFileTooLarge)
	}
	return strings.TrimPrefix(string(data), "\ufeff"), true, nil
}
