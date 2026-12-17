// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kirpicheff/anyui"
)

type domainGroup struct {
	name, text string
	count      int
	valErr     string
	lowerName  string
	lowerText  string
	cachedName string
	cachedText string
	cached     bool
}

func (g *domainGroup) ensureCache() {
	if g.cached && g.cachedName == g.name && g.cachedText == g.text {
		return
	}
	g.count = countDomainLines(g.text)
	if _, err := domainRules(g.text); err != nil {
		g.valErr = err.Error()
	} else {
		g.valErr = ""
	}
	g.lowerName = strings.ToLower(g.name)
	g.lowerText = strings.ToLower(g.text)
	g.cachedName = g.name
	g.cachedText = g.text
	g.cached = true
}

func (g *domainGroup) invalidateCache() {
	g.cached = false
}

type domainEditor struct {
	groups     []domainGroup
	name       string
	totalCache int
	totalValid bool
}

func newDomainEditor(groups []domainGroup) domainEditor {
	e := domainEditor{groups: groups}
	e.recomputeTotal()
	return e
}

func (e *domainEditor) invalidateTotal() {
	e.totalValid = false
}

func (e *domainEditor) recomputeTotal() {
	total := 0
	for i := range e.groups {
		e.groups[i].ensureCache()
		total += e.groups[i].count
	}
	e.totalCache = total
	e.totalValid = true
}

func domainLines(text string) []string {
	var domains []string
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if line != "" && !strings.HasPrefix(line, "#") {
			domains = append(domains, line)
		}
	}
	return domains
}

func catalogHost(domain string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(domain, "*."), "."))
}

func groupDomains(text string, catalog map[string]string) []domainGroup {
	type acc struct {
		name  string
		lines []string
	}
	var collected []acc
	groupIndex := make(map[string]int)
	var heading string
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			heading = strings.TrimSpace(strings.TrimPrefix(line, "#"))
			continue
		}
		name := heading
		if name == "" {
			name = catalog[catalogHost(line)]
		}
		if name == "" {
			name = "Другие домены"
		}
		index, exists := groupIndex[name]
		if !exists {
			groupIndex[name] = len(collected)
			collected = append(collected, acc{name: name, lines: []string{line}})
			continue
		}
		collected[index].lines = append(collected[index].lines, line)
	}
	groups := make([]domainGroup, len(collected))
	for i, item := range collected {
		groups[i] = domainGroup{
			name: item.name,
			text: strings.Join(item.lines, "\n"),
		}
		groups[i].ensureCache()
	}
	return groups
}

func displayGroupName(tr *uiStrings, name string) string {
	switch name {
	case "Другие домены":
		return tr.OtherDomains
	case "Общие домены":
		return tr.GeneralDomains
	case "ChatGPT и Codex":
		if tr == &stringsEN {
			return "ChatGPT & Codex"
		}
		return name
	case "Claude и Claude Code":
		if tr == &stringsEN {
			return "Claude & Claude Code"
		}
		return name
	case "Gemini и Antigravity":
		if tr == &stringsEN {
			return "Gemini & Antigravity"
		}
		return name
	default:
		return name
	}
}

func serviceCatalog(text string) map[string]string {
	catalog := make(map[string]string)
	for _, group := range groupDomains(text, nil) {
		for _, line := range domainLines(group.text) {
			host := catalogHost(line)
			if group.name != "Общие домены" || catalog[host] == "" {
				catalog[host] = group.name
			}
		}
	}
	return catalog
}

func (e *domainEditor) list() string {
	var b strings.Builder
	size := 0
	for _, g := range e.groups {
		size += len(g.name) + len(g.text) + 5
	}
	b.Grow(size)
	for _, group := range e.groups {
		started := false
		for raw := range strings.SplitSeq(group.text, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || line[0] == '#' {
				continue
			}
			if !started {
				if b.Len() != 0 {
					b.WriteString("\n\n")
				}
				b.WriteString("# ")
				b.WriteString(group.name)
				started = true
			}
			b.WriteByte('\n')
			b.WriteString(line)
		}
	}
	return b.String()
}

func countDomainLines(text string) int {
	n := 0
	for len(text) > 0 {
		var line string
		if idx := strings.IndexByte(text, '\n'); idx >= 0 {
			line = text[:idx]
			text = text[idx+1:]
		} else {
			line = text
			text = ""
		}
		line = strings.TrimSpace(line)
		if line != "" && line[0] != '#' {
			n++
		}
	}
	return n
}

func (e *domainEditor) totalDomains() int {
	if !e.totalValid {
		e.recomputeTotal()
	}
	return e.totalCache
}

func (e *domainEditor) add() string {
	name := strings.Join(strings.Fields(e.name), " ")
	if name == "" {
		return ""
	}
	e.name = ""
	for i := range e.groups {
		if strings.EqualFold(e.groups[i].name, name) {
			return e.groups[i].name
		}
	}
	g := domainGroup{name: name}
	g.ensureCache()
	e.groups = append(e.groups, g)
	e.invalidateTotal()
	return name
}

func (d *desktop) applyRemoveGroup() {
	editor := &d.dns
	if d.pendingRemoveList == "proxy" {
		editor = &d.proxy
	}
	idx := d.pendingRemoveIdx
	if idx >= 0 && idx < len(editor.groups) {
		removedName := editor.groups[idx].name
		editor.groups = append(editor.groups[:idx], editor.groups[idx+1:]...)
		editor.invalidateTotal()
		if d.routingSelectedName == removedName {
			d.routingSelectedName = ""
			d.routingCompactDetail = false
		}
		d.updateDraftDirty()
	}
}

func (d *desktop) drawRouting(u *anyui.UI, compact bool) {
	tr := d.tr()
	if d.routingTab != "proxy" {
		d.routingTab = "dns"
	}
	locked := d.settingsLocked()
	dirty := d.routingDirty
	showFooter := dirty || d.state.Task == "publish" || d.state.Task == "apply"

	editor := &d.dns
	listID := "dns"
	if d.routingTab == "proxy" {
		editor = &d.proxy
		listID = "proxy"
	}

	// Compact detail screen: dedicated full-height TextArea outside ScrollView so
	// mouse-wheel scrolling works smoothly over all domains.
	if compact && d.routingCompactDetail {
		selIdx := d.selectedRoutingGroupIdx(editor, "")
		if selIdx < 0 {
			d.routingCompactDetail = false
		} else {
			renderCompactDetail := func() {
				d.drawCompactRoutingDetail(u, listID, editor, selIdx, locked)
			}
			if showFooter {
				u.DockBottom(spaceMD, 50, renderCompactDetail, func() {
					d.drawRoutingFooter(u, tr, locked, true)
				})
				return
			}
			renderCompactDetail()
			return
		}
	}

	topH := anyui.Dp(86)
	if compact {
		topH = 122
	}

	addService := func() {
		if locked {
			return
		}
		if added := editor.add(); added != "" {
			d.routingQuery = ""
			d.routingSelectedName = added
			if compact {
				d.routingCompactDetail = true
			}
			d.updateDraftDirty()
		}
	}

	renderBody := func() {
		u.DockTop(spaceMD, topH, func() {
			u.Column(spaceMD, func() {
				if compact {
					u.Label(tr.RoutingTitle, anyui.FontSize(fontDisplay), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary))
					d.drawRoutingTabs(u, tr)
					u.TextInput("routing-search", &d.routingQuery, tr.SearchPlaceholder,
						anyui.FillWidth(), anyui.Height(34), anyui.FontSize(fontCaption),
						anyui.Radius(radiusSM), anyui.Bg(uiPalette.BgRecessed),
						anyui.BorderColor(uiPalette.Border), anyui.FocusBorderColor(uiPalette.BorderFocus),
						anyui.Icon(svgSearch), anyui.Clearable())
				} else {
					// Clean inline header: Title left, sleek segmented tabs right.
					u.RowFlex(spaceMD, 36,
						anyui.FlexItem{Weight: 1, Fn: func() {
							u.RowCentered(0, 36, func() {
								u.Label(tr.RoutingTitle, anyui.FontSize(fontDisplay), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary))
							})
						}},
						anyui.FlexItem{FixedDp: 256, Fn: func() {
							d.drawRoutingTabs(u, tr)
						}},
					)
					// Unified 36dp search + add toolbar.
					u.RowFlex(spaceSM, 36,
						anyui.FlexItem{Weight: 1, Fn: func() {
							u.TextInput("routing-search", &d.routingQuery, tr.SearchPlaceholder,
								anyui.FillWidth(), anyui.Height(36), anyui.FontSize(fontCaption),
								anyui.Radius(radiusSM), anyui.Bg(uiPalette.BgRecessed),
								anyui.BorderColor(uiPalette.Border), anyui.FocusBorderColor(uiPalette.BorderFocus),
								anyui.Icon(svgSearch), anyui.Clearable())
						}},
						anyui.FlexItem{FixedDp: 172, Fn: func() {
							u.TextInput("new-service", &editor.name, tr.NewServicePlaceholder,
								anyui.FillWidth(), anyui.Height(36), anyui.FontSize(fontCaption),
								anyui.Radius(radiusSM), anyui.Bg(uiPalette.BgRecessed),
								anyui.BorderColor(uiPalette.Border), anyui.FocusBorderColor(uiPalette.BorderFocus),
								anyui.ReadOnly(locked), anyui.OnSubmit(addService))
						}},
						anyui.FlexItem{FixedDp: 102, Fn: func() {
							if uiButton(u, "add", tr.AddService, btnSecondary, locked,
								anyui.FillWidth(), anyui.Height(36), anyui.FontSize(fontCaption),
								anyui.Icon(svgPlus), anyui.Padding(8)) {
								addService()
							}
						}},
					)
				}
			})
		}, func() {
			if compact {
				// Keep Add available even after the last group is deleted.
				u.DockBottom(spaceSM, 36, func() {
					d.drawRoutingServiceListPane(u, listID, editor, locked, true)
				}, func() {
					u.RowFlex(spaceSM, 36,
						anyui.FlexItem{Weight: 1, Fn: func() {
							u.TextInput("new-service", &editor.name, tr.NewServicePlaceholder,
								anyui.FillWidth(), anyui.Height(36), anyui.FontSize(fontCaption),
								anyui.Radius(radiusSM), anyui.Bg(uiPalette.BgRecessed),
								anyui.BorderColor(uiPalette.Border), anyui.FocusBorderColor(uiPalette.BorderFocus),
								anyui.ReadOnly(locked), anyui.OnSubmit(addService))
						}},
						anyui.FlexItem{FixedDp: 104, Fn: func() {
							if uiButton(u, "add", tr.AddService, btnSecondary, locked,
								anyui.FillWidth(), anyui.Height(36), anyui.FontSize(fontCaption),
								anyui.Icon(svgPlus), anyui.Padding(8)) {
								addService()
							}
						}},
					)
				})
				return
			}
			if len(editor.groups) == 0 {
				uiEmptyState(u, svgRoute, tr.EmptyServicesTitle, tr.EmptyServicesSubtitle, "", "")
				return
			}
			if d.selectedRoutingGroupIdx(editor, d.routingQuery) < 0 && strings.TrimSpace(d.routingQuery) != "" {
				if uiEmptyState(u, svgSearch, tr.EmptySearchTitle, tr.EmptySearchSubtitle, "clear-route-search", tr.ResetFilter) {
					d.routingQuery = ""
				}
				return
			}
			// Wide Master-Detail layout: left scrollable service list with viewport-clipped
			// hit-testing; right full-height TextArea outside ScrollView for smooth mouse-wheel scrolling.
			u.RowFlex(spaceMD, 0,
				anyui.FlexItem{FixedDp: 236, Fn: func() {
					d.drawRoutingServiceListPane(u, listID, editor, locked, false)
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					d.drawRoutingDetailPane(u, listID, editor, locked)
				}},
			)
		})
	}

	if showFooter {
		u.DockBottom(spaceMD, 50, renderBody, func() {
			d.drawRoutingFooter(u, tr, locked, compact)
		})
		return
	}
	renderBody()
}

func (d *desktop) selectedRoutingGroupIdx(e *domainEditor, query string) int {
	tr := d.tr()
	q := strings.ToLower(strings.TrimSpace(query))
	firstMatch := -1
	for i := range e.groups {
		g := &e.groups[i]
		g.ensureCache()
		dispName := displayGroupName(tr, g.name)
		if q != "" &&
			!strings.Contains(g.lowerName, q) &&
			!strings.Contains(strings.ToLower(dispName), q) &&
			!strings.Contains(g.lowerText, q) {
			continue
		}
		if firstMatch < 0 {
			firstMatch = i
		}
		if g.name == d.routingSelectedName {
			return i
		}
	}
	if firstMatch >= 0 {
		d.routingSelectedName = e.groups[firstMatch].name
		return firstMatch
	}
	return -1
}

func (d *desktop) drawRoutingServiceListPane(u *anyui.UI, listID string, e *domainEditor, locked, compact bool) {
	tr := d.tr()
	if len(e.groups) == 0 {
		uiEmptyState(u, svgRoute, tr.EmptyServicesTitle, tr.EmptyServicesSubtitle, "", "")
		return
	}

	// Capture the exact ScrollView viewport in pixels before entering ScrollView so
	// scrolled-out rows never intercept clicks intended for the toolbar above.
	viewRectPx := u.CurrentAreaPx()
	query := strings.ToLower(strings.TrimSpace(d.routingQuery))
	selIdx := d.selectedRoutingGroupIdx(e, d.routingQuery)

	u.ScrollView("routing-"+listID, func() {
		matched := 0
		u.IDScope(listID, func() {
			u.Column(4, func() {
				for i := range e.groups {
					group := &e.groups[i]
					group.ensureCache()
					dispName := displayGroupName(tr, group.name)
					if query != "" &&
						!strings.Contains(group.lowerName, query) &&
						!strings.Contains(strings.ToLower(dispName), query) &&
						!strings.Contains(group.lowerText, query) {
						continue
					}
					matched++
					idx := i
					count := group.count
					selected := !compact && idx == selIdx
					u.IDScope(group.name, func() {
						d.drawServiceListRow(u, dispName, count, selected, group.valErr != "", locked, compact, viewRectPx, func() {
							d.routingSelectedName = group.name
							if compact {
								d.routingCompactDetail = true
							}
						}, func() {
							d.openRemoveGroupConfirm(listID, idx, dispName, count)
						})
					})
				}
				if matched == 0 && query != "" {
					if uiEmptyState(u, svgSearch, tr.EmptySearchTitle, tr.EmptySearchSubtitle, "clear-route-search", tr.ResetFilter) {
						d.routingQuery = ""
					}
				}
			})
		})
	}, anyui.Padding(1))
}

func (d *desktop) drawServiceListRow(u *anyui.UI, name string, count int, selected, hasErr, locked, compact bool, viewRectPx anyui.Rect, onSelect, onRemove func()) {
	tr := d.tr()
	const rowH anyui.Dp = 38
	bg := uiPalette.BgSecondary
	hoverBg := uiPalette.BgElevated
	borderCol := uiPalette.BorderSubtle
	textCol := uiPalette.TextSecondary
	if selected {
		bg = uiPalette.BgInteractive
		hoverBg = uiPalette.BgInteractive
		borderCol = uiPalette.BorderHover
		textCol = uiPalette.TextPrimary
	}
	if hasErr {
		borderCol = uiPalette.StatusDangerBorder
	}

	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		c.DrawRoundedBox(area, u.ScaleF(radiusSM), bg, 1, borderCol)
		visPx := area.Intersect(viewRectPx)
		box := dpRectFromPx(u, area)
		mx, my := u.MousePosPx()
		cursorInsideView := viewRectPx.Contains(mx.Int(), my.Int())

		// Only register interactive buttons strictly inside the visible ScrollView viewport
		// (visPx = area.Intersect(viewRectPx)) so scrolled-out rows behind the top toolbar
		// can NEVER intercept clicks intended for "Добавить" or "Поиск".
		if !visPx.Empty() {
			delW := 0
			if compact {
				delW = 34
			}
			mainPx := anyui.Rect{
				X: visPx.X, Y: visPx.Y,
				W: max(visPx.W-u.Scale(anyui.Dp(delW)).Int(), 1), H: visPx.H,
			}
			mainDp := dpRectFromPx(u, mainPx)
			btnHover := transparentColor
			if cursorInsideView {
				btnHover = hoverBg.WithAlpha(140)
			}
			u.LayoutRect(mainDp, func() {
				if u.Button("service", "",
					anyui.FillWidth(), anyui.Height(anyui.Dp(mainDp.H)), anyui.Radius(radiusSM), anyui.Padding(0),
					anyui.Bg(transparentColor), anyui.HoverBg(btnHover),
					anyui.BorderColor(transparentColor), anyui.HoverBorderColor(transparentColor),
					anyui.FocusBorderColor(transparentColor)) {
					u.SetFocus("")
					onSelect()
				}
			})
			if compact {
				delPx := anyui.Rect{
					X: area.X + area.W - u.Scale(34).Int(),
					Y: area.Y + u.Scale(5).Int(),
					W: u.Scale(28).Int(),
					H: u.Scale(28).Int(),
				}
				delVisPx := delPx.Intersect(viewRectPx)
				if !delVisPx.Empty() && delVisPx.H >= delPx.H/2 {
					delDp := dpRectFromPx(u, delVisPx)
					u.LayoutRect(delDp, func() {
						if uiIconButton(u, "remove", svgTrash, anyui.Dp(min(delDp.H, 28)), true, locked,
							anyui.HoverBg(uiPalette.StatusDangerBg), anyui.TextColor(uiPalette.TextMuted),
							anyui.HoverTextColor(uiPalette.StatusDangerText)) {
							onRemove()
						}
						u.Tooltip(tr.RemoveGroupTooltip, delDp)
					})
				}
			}
		}

		rightReserve := 48
		if compact {
			rightReserve = 78
		}
		textBox := anyui.Rect{X: box.X + 11, Y: box.Y, W: max(box.W-11-rightReserve, 24), H: box.H}
		u.LayoutRect(textBox, func() {
			u.RowCentered(0, rowH, func() {
				opts := []anyui.Option{anyui.FontSize(fontCaption), anyui.TextColor(textCol), anyui.Ellipsis()}
				if selected {
					opts = append(opts, anyui.Bold())
				}
				u.Label(name, opts...)
			})
		})

		badgeRight := 8
		if compact {
			badgeRight = 38
		}
		badgeBox := anyui.Rect{X: box.X + box.W - badgeRight - 36, Y: box.Y, W: 36, H: box.H}
		u.LayoutRect(badgeBox, func() {
			u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, 0, rowH, func() {
				u.Badge(strconv.Itoa(count), anyui.Mono(), anyui.FontSize(10),
					anyui.Bg(uiPalette.BgRecessed), anyui.TextColor(uiPalette.TextMuted),
					anyui.Radius(radiusXS), anyui.Padding(5))
			})
		})
	}, anyui.FillWidth(), anyui.Height(rowH))
}

func (d *desktop) drawRoutingDetailPane(u *anyui.UI, listID string, e *domainEditor, locked bool) {
	tr := d.tr()
	idx := d.selectedRoutingGroupIdx(e, d.routingQuery)
	if idx < 0 {
		uiEmptyState(u, svgRoute, tr.EmptySearchTitle, tr.RoutingSelectService, "", "")
		return
	}
	group := &e.groups[idx]
	group.ensureCache()
	dispName := displayGroupName(tr, group.name)

	u.IDScope(listID, func() {
		u.IDScope(group.name, func() {
			u.Card(func() {
				u.DockTop(spaceSM, 34, func() {
					u.RowFlex(spaceSM, 32,
						anyui.FlexItem{Weight: 1, Fn: func() {
							u.RowFlex(8, 32,
								anyui.FlexItem{Weight: 1, Fn: func() {
									u.RowCentered(0, 32, func() {
										u.Label(dispName, anyui.FontSize(fontSubheading), anyui.Bold(),
											anyui.TextColor(uiPalette.TextPrimary), anyui.FillWidth(), anyui.Ellipsis())
									})
								}},
								anyui.FlexItem{FixedDp: 42, Fn: func() {
									u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, 0, 32, func() {
										u.Badge(strconv.Itoa(group.count), anyui.Mono(), anyui.FontSize(10),
											anyui.Bg(uiPalette.BgRecessed), anyui.TextColor(uiPalette.TextSecondary),
											anyui.Radius(radiusXS), anyui.Padding(6))
									})
								}},
							)
						}},
						anyui.FlexItem{FixedDp: 30, Fn: func() {
							if uiIconButton(u, "remove", svgTrash, 30, true, locked,
								anyui.HoverBg(uiPalette.StatusDangerBg), anyui.TextColor(uiPalette.TextMuted),
								anyui.HoverTextColor(uiPalette.StatusDangerText)) {
								d.openRemoveGroupConfirm(listID, idx, dispName, group.count)
							}
							u.Tooltip(tr.RemoveGroupTooltip, u.CurrentArea())
						}},
					)
				}, func() {
					d.drawRoutingTextAreaWithFooter(u, e, group, tr, locked)
				})
			}, anyui.FillWidth(), anyui.FillHeight(), anyui.Padding(12), anyui.Radius(radiusMD),
				anyui.Bg(uiPalette.BgSecondary), anyui.BorderColor(uiPalette.Border))
		})
	})
}

func (d *desktop) drawCompactRoutingDetail(u *anyui.UI, listID string, e *domainEditor, idx int, locked bool) {
	tr := d.tr()
	group := &e.groups[idx]
	group.ensureCache()
	dispName := displayGroupName(tr, group.name)

	u.IDScope(listID, func() {
		u.IDScope(group.name, func() {
			u.DockTop(spaceSM, 34, func() {
				u.RowFlex(spaceSM, 32,
					anyui.FlexItem{FixedDp: 88, Fn: func() {
						if uiButton(u, "routing-back", tr.Back, btnGhost, false,
							anyui.Icon(svgChevronLeft), anyui.Height(30), anyui.Padding(6), anyui.FontSize(fontCaption)) {
							d.routingCompactDetail = false
						}
					}},
					anyui.FlexItem{Weight: 1, Fn: func() {
						u.RowCentered(6, 30, func() {
							u.Label(dispName, anyui.FontSize(fontSubheading), anyui.Bold(),
								anyui.TextColor(uiPalette.TextPrimary), anyui.Ellipsis())
						})
					}},
					anyui.FlexItem{FixedDp: 30, Fn: func() {
						if uiIconButton(u, "remove", svgTrash, 30, true, locked,
							anyui.HoverBg(uiPalette.StatusDangerBg), anyui.TextColor(uiPalette.TextMuted),
							anyui.HoverTextColor(uiPalette.StatusDangerText)) {
							d.openRemoveGroupConfirm(listID, idx, dispName, group.count)
						}
					}},
				)
			}, func() {
				d.drawRoutingTextAreaWithFooter(u, e, group, tr, locked)
			})
		})
	})
}

func (d *desktop) drawRoutingTextAreaWithFooter(u *anyui.UI, e *domainEditor, group *domainGroup, tr *uiStrings, locked bool) {
	footerH := anyui.Dp(18)
	if group.valErr != "" {
		footerH = 38
	}
	u.DockBottom(spaceSM, footerH, func() {
		taH := anyui.Dp(max(u.CurrentArea().H-2, 96))
		borderCol := uiPalette.Border
		focusBorderCol := uiPalette.BorderFocus
		if group.valErr != "" {
			borderCol = uiPalette.StatusDanger
			focusBorderCol = uiPalette.StatusDanger
		}
		taOpts := []anyui.Option{
			anyui.FillWidth(), anyui.Height(taH), anyui.FontSize(fontCaption),
			anyui.Mono(), anyui.Radius(radiusSM), anyui.Bg(uiPalette.BgRecessed),
			anyui.BorderColor(borderCol), anyui.FocusBorderColor(focusBorderCol),
			anyui.ReadOnly(locked), anyui.WordWrap(), anyui.LineNumbers(),
		}
		if u.TextArea("domains", &group.text, tr.DomainsPlaceholder, taOpts...) {
			group.invalidateCache()
			e.invalidateTotal()
			d.updateDraftDirty()
		}
	}, func() {
		if group.valErr != "" {
			u.Column(4, func() {
				u.RowFlex(6, 16,
					anyui.FlexItem{FixedDp: 14, Fn: func() {
						u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
							sz := u.Scale(12).Int()
							c.DrawSVG(svgAlert, area.X, area.Y+(area.H-sz)/2, sz, uiPalette.StatusDanger)
						}, anyui.Width(14), anyui.Height(16))
					}},
					anyui.FlexItem{Weight: 1, Fn: func() {
						u.Label(localizeBackendMessage(d.lang(), group.valErr),
							anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.StatusDangerText),
							anyui.FillWidth(), anyui.Ellipsis())
					}},
				)
				u.Label(tr.DomainsHint, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextMuted),
					anyui.FillWidth(), anyui.Ellipsis())
			})
			return
		}
		u.Label(tr.DomainsHint, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextMuted),
			anyui.FillWidth(), anyui.Ellipsis())
	})
}

func (d *desktop) drawRoutingTabs(u *anyui.UI, tr *uiStrings) {
	dnsLabel := fmt.Sprintf("%s  %d", tr.TabDNS, d.dns.totalDomains())
	proxyLabel := fmt.Sprintf("%s  %d", tr.TabProxy, d.proxy.totalDomains())
	target := float32(0)
	if d.routingTab == "proxy" {
		target = 1
	}
	animPos := d.motion.float("routing-tab", target, 0.14)

	u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
		c.DrawRoundedBox(area, u.ScaleF(radiusSM), uiPalette.BgRecessed, 1, uiPalette.Border)
		pad := u.Scale(3).Int()
		innerW := area.W - pad*2
		halfW := innerW / 2
		pillX := area.X + pad + int(animPos*float32(halfW))
		pill := anyui.Rect{X: pillX, Y: area.Y + pad, W: halfW, H: area.H - pad*2}
		c.FillRoundedRect(pill, u.ScaleF(radiusXS), uiPalette.BgInteractive)

		box := dpRectFromPx(u, anyui.Rect{
			X: area.X + pad, Y: area.Y + pad,
			W: max(area.W-pad*2, 20), H: max(area.H-pad*2, 20),
		})
		u.LayoutRect(box, func() {
			u.RowFlex(0, anyui.Dp(box.H),
				anyui.FlexItem{Weight: 1, Fn: func() {
					active := d.routingTab == "dns"
					fg := uiPalette.TextSecondary
					opts := []anyui.Option{
						anyui.FillWidth(), anyui.Height(anyui.Dp(box.H)), anyui.Radius(radiusXS), anyui.Padding(4),
						anyui.FontSize(fontCaption),
						anyui.Bg(transparentColor), anyui.HoverBg(transparentColor),
						anyui.BorderColor(transparentColor), anyui.HoverBorderColor(transparentColor),
						anyui.FocusBorderColor(transparentColor),
						anyui.HoverTextColor(uiPalette.TextPrimary),
					}
					if active {
						fg = uiPalette.TextPrimary
						opts = append(opts, anyui.Bold())
					}
					opts = append(opts, anyui.TextColor(fg))
					if u.Button("tab-dns", dnsLabel, opts...) {
						u.SetFocus("")
						d.routingTab = "dns"
					}
					note := tr.DNSNoteVPS
					if d.draft.AccessID != "" {
						note = tr.DNSNoteSelfHost
					}
					u.Tooltip(note, u.CurrentArea())
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					active := d.routingTab == "proxy"
					fg := uiPalette.TextSecondary
					opts := []anyui.Option{
						anyui.FillWidth(), anyui.Height(anyui.Dp(box.H)), anyui.Radius(radiusXS), anyui.Padding(4),
						anyui.FontSize(fontCaption),
						anyui.Bg(transparentColor), anyui.HoverBg(transparentColor),
						anyui.BorderColor(transparentColor), anyui.HoverBorderColor(transparentColor),
						anyui.FocusBorderColor(transparentColor),
						anyui.HoverTextColor(uiPalette.TextPrimary),
					}
					if active {
						fg = uiPalette.TextPrimary
						opts = append(opts, anyui.Bold())
					}
					opts = append(opts, anyui.TextColor(fg))
					if u.Button("tab-proxy", proxyLabel, opts...) {
						u.SetFocus("")
						d.routingTab = "proxy"
					}
					u.Tooltip(tr.ProxyNote, u.CurrentArea())
				}},
			)
		})
	}, anyui.FillWidth(), anyui.Height(36))
}

func (d *desktop) drawRoutingFooter(u *anyui.UI, tr *uiStrings, locked, compact bool) {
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
			u.RowFlex(spaceSM, 32,
				anyui.FlexItem{FixedDp: 92, Fn: func() {
					if uiButton(u, "revert-routes", tr.RevertChanges, btnGhost, locked,
						anyui.FillWidth(), anyui.Height(32), anyui.FontSize(fontCaption), anyui.Padding(6)) {
						d.revertRoutingDraft()
					}
				}},
				anyui.FlexItem{Weight: 1, Fn: func() {
					if uiButton(u, "save", label, btnPrimary, locked,
						anyui.FillWidth(), anyui.Height(32), anyui.FontSize(fontCaption), anyui.Padding(8)) {
						d.saveFormConfig()
					}
				}},
			)
			return
		}
		u.RowFlex(spaceSM, 32,
			anyui.FlexItem{Weight: 1, Fn: func() {
				u.RowCentered(6, 32, func() {
					u.StatusDot(uiPalette.StatusWarning, tr.UnsavedChanges,
						anyui.FontSize(fontCaption), anyui.TextColor(uiPalette.TextSecondary))
				})
			}},
			anyui.FlexItem{FixedDp: 96, Fn: func() {
				if uiButton(u, "revert-routes", tr.RevertChanges, btnGhost, locked,
					anyui.FillWidth(), anyui.Height(32), anyui.FontSize(fontCaption), anyui.Padding(8)) {
					d.revertRoutingDraft()
				}
			}},
			anyui.FlexItem{FixedDp: 204, Fn: func() {
				if uiButton(u, "save", label, btnPrimary, locked,
					anyui.FillWidth(), anyui.Height(32), anyui.FontSize(fontCaption), anyui.Padding(10)) {
					d.saveFormConfig()
				}
			}},
		)
	}, anyui.Padding(9), anyui.BorderColor(uiPalette.StatusWarningBorder))
}
