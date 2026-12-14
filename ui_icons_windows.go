// SPDX-License-Identifier: GPL-3.0-or-later

package main

// Monochrome 24x24 geometric SVG icons (uniform 1.75px stroke weight).
// AnyUI rasterizes and caches each icon by (hash, sizePx), keeping runtime cost negligible.
const (
	svgPower = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 3V11"/><path d="M17.66 6.34A8 8 0 1 1 6.34 6.34"/></svg>`

	svgRoute = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="6" r="2.5"/><path d="M8.5 18H13A3 3 0 0 0 16 15V9A3 3 0 0 1 19 6"/><path d="M6 15.5V8A2 2 0 0 1 8 6H12"/></svg>`

	svgServer = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><rect x="3" y="4" width="18" height="6.5"/><rect x="3" y="13.5" width="18" height="6.5"/><circle cx="7" cy="7.25" r="1" fill="currentColor" stroke="none"/><circle cx="7" cy="16.75" r="1" fill="currentColor" stroke="none"/></svg>`

	svgLog = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><rect x="3" y="4" width="18" height="16"/><path d="M7 9L10 12L7 15"/><line x1="12" y1="15" x2="17" y2="15"/></svg>`

	svgSettings = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><line x1="4" y1="7" x2="6.8" y2="7"/><circle cx="9" cy="7" r="2.2"/><line x1="11.2" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="12.8" y2="12"/><circle cx="15" cy="12" r="2.2"/><line x1="17.2" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="7.8" y2="17"/><circle cx="10" cy="17" r="2.2"/><line x1="12.2" y1="17" x2="20" y2="17"/></svg>`

	svgKey = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><circle cx="8" cy="14" r="4"/><path d="M11 11L20 4"/><path d="M16 7L19 10"/><path d="M18.5 5.2L20.8 7.5"/></svg>`

	svgCopy = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><rect x="9" y="9" width="11" height="11"/><path d="M5 15H4V4H15V5"/></svg>`

	svgCheck = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4,12.5 9.5,18 20,6.5"/></svg>`

	svgAlert = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><polygon points="12,3 22,20 2,20"/><line x1="12" y1="9.5" x2="12" y2="14"/><circle cx="12" cy="17" r="1" fill="currentColor" stroke="none"/></svg>`

	svgInfo = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><circle cx="12" cy="12" r="9"/><line x1="12" y1="11" x2="12" y2="16.5"/><circle cx="12" cy="7.5" r="1" fill="currentColor" stroke="none"/></svg>`

	svgPlus = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`

	svgTrash = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><line x1="4" y1="6.5" x2="20" y2="6.5"/><path d="M9 6.5V4.5H15V6.5"/><path d="M6.5 6.5L7.5 19.5H16.5L17.5 6.5"/><line x1="10" y1="10" x2="10" y2="16.5"/><line x1="14" y1="10" x2="14" y2="16.5"/></svg>`

	svgClose = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/></svg>`

	svgChevronLeft = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="15,5 8,12 15,19"/></svg>`

	svgChevronRight = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9,5 16,12 9,19"/></svg>`

	svgSearch = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><circle cx="10.5" cy="10.5" r="6.5"/><line x1="15.5" y1="15.5" x2="20.5" y2="20.5"/></svg>`

	svgFile = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="M6 3H14L19 8V21H6V3Z"/><polyline points="14,3 14,8 19,8"/></svg>`

	svgClipboard = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><rect x="5" y="5" width="14" height="16"/><rect x="9" y="3" width="6" height="4"/></svg>`

	svgActivity = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><polyline points="3,12 7,12 10,5 14,19 17,12 21,12"/></svg>`

	svgLogOut = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="M10 4H5V20H10"/><polyline points="15,8 19.5,12 15,16"/><line x1="9" y1="12" x2="19" y2="12"/></svg>`

	svgRefresh = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="M20 12A8 8 0 1 1 17.66 6.34"/><polyline points="20,4 20,9 15,9"/></svg>`

	svgPlay = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><polygon points="6,4 20,12 6,20"/></svg>`

	svgStop = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="6" y="6" width="12" height="12"/></svg>`
)
