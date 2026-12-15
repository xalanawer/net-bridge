// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/kirpicheff/anyui"
)

type serviceTestStatus uint8

const (
	testStatusIdle serviceTestStatus = iota
	testStatusPending
	testStatusRunning
	testStatusOK
	testStatusFail
)

type serviceTestErrCode uint8

const (
	testErrNone serviceTestErrCode = iota
	testErrTimeout
	testErrDNS
	testErrTLS
	testErrNetwork
	testErrHTTP
)

type serviceTestItem struct {
	Name      string
	Host      string
	URL       string
	Status    serviceTestStatus
	Latency   time.Duration
	ErrCode   serviceTestErrCode
	HTTPCode  int
	Challenge bool
	ViaTUN    bool
}

type serviceTestSnapshot struct {
	Items     []serviceTestItem
	Running   bool
	Completed int
	OKCount   int
	FailCount int
	HasRun    bool
}

type serviceTestRunner struct {
	mu      sync.Mutex
	items   []serviceTestItem
	running bool
	hasRun  bool
	runID   uint64
	cancel  context.CancelFunc
	probe   func(ctx context.Context, item serviceTestItem) (time.Duration, int, serviceTestErrCode)
}

func defaultServiceTestItems() []serviceTestItem {
	return []serviceTestItem{
		{Name: "Gemini", Host: "gemini.google.com", URL: "https://gemini.google.com/"},
		{Name: "ChatGPT", Host: "chatgpt.com", URL: "https://chatgpt.com/"},
		{Name: "Claude", Host: "claude.ai", URL: "https://claude.ai/"},
		{Name: "Grok", Host: "grok.com", URL: "https://grok.com/"},
		{Name: "Patreon", Host: "www.patreon.com", URL: "https://www.patreon.com/"},
		{Name: "YouTube", Host: "www.youtube.com", URL: "https://www.youtube.com/generate_204"},
		{Name: "Spotify", Host: "open.spotify.com", URL: "https://open.spotify.com/"},
		{Name: "TikTok", Host: "www.tiktok.com", URL: "https://www.tiktok.com/"},
		{Name: "Copilot", Host: "copilot.microsoft.com", URL: "https://copilot.microsoft.com/"},
		{Name: "HuggingFace", Host: "huggingface.co", URL: "https://huggingface.co/"},
		{Name: "Discord", Host: "discord.com", URL: "https://discord.com/"},
	}
}

func (r *serviceTestRunner) ensureInitLocked() {
	if len(r.items) == 0 {
		r.items = defaultServiceTestItems()
	}
}

func (r *serviceTestRunner) snapshot() serviceTestSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureInitLocked()
	out := serviceTestSnapshot{
		Items:   make([]serviceTestItem, len(r.items)),
		Running: r.running,
		HasRun:  r.hasRun,
	}
	copy(out.Items, r.items)
	for _, it := range out.Items {
		switch it.Status {
		case testStatusOK:
			out.Completed++
			out.OKCount++
		case testStatusFail:
			out.Completed++
			out.FailCount++
		}
	}
	return out
}

func (r *serviceTestRunner) stop() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.running {
		return false
	}
	r.runID++
	if r.cancel != nil {
		r.cancel()
		r.cancel = nil
	}
	r.running = false
	for i := range r.items {
		if r.items[i].Status == testStatusPending || r.items[i].Status == testStatusRunning {
			r.items[i].Status = testStatusIdle
		}
	}
	return true
}

func (r *serviceTestRunner) start(parent context.Context, onUpdate func(), onFinish func(okCount, total int)) {
	r.mu.Lock()
	r.ensureInitLocked()
	if r.cancel != nil {
		r.cancel()
	}
	r.runID++
	myID := r.runID
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	r.cancel = cancel
	r.running = true
	r.hasRun = true
	for i := range r.items {
		r.items[i].Status = testStatusPending
		r.items[i].Latency = 0
		r.items[i].ErrCode = testErrNone
		r.items[i].HTTPCode = 0
		r.items[i].Challenge = false
		r.items[i].ViaTUN = false
	}
	probeFn := r.probe
	if probeFn == nil {
		probeFn = probeServiceHTTP
	}
	total := len(r.items)
	r.mu.Unlock()

	if onUpdate != nil {
		onUpdate()
	}

	go func() {
		defer cancel()
		okCount := 0
		for i := 0; i < total; i++ {
			if ctx.Err() != nil {
				return
			}
			r.mu.Lock()
			if r.runID != myID {
				r.mu.Unlock()
				return
			}
			r.items[i].Status = testStatusRunning
			target := r.items[i]
			r.mu.Unlock()

			if onUpdate != nil {
				onUpdate()
			}

			reqCtx, reqCancel := context.WithTimeout(ctx, 6*time.Second)
			viaTUN := isHostFakeIP(reqCtx, target.Host)
			latency, httpCode, errCode := probeFn(reqCtx, target)
			reqCancel()

			if ctx.Err() != nil {
				return
			}

			r.mu.Lock()
			if r.runID != myID {
				r.mu.Unlock()
				return
			}
			r.items[i].Latency = latency
			r.items[i].HTTPCode = httpCode
			r.items[i].ErrCode = errCode
			r.items[i].ViaTUN = viaTUN
			r.items[i].Challenge = errCode == testErrNone && httpCode == http.StatusForbidden
			if errCode == testErrNone {
				r.items[i].Status = testStatusOK
				okCount++
			} else {
				r.items[i].Status = testStatusFail
			}
			r.mu.Unlock()

			if onUpdate != nil {
				onUpdate()
			}
		}

		r.mu.Lock()
		if r.runID != myID {
			r.mu.Unlock()
			return
		}
		r.running = false
		r.cancel = nil
		r.mu.Unlock()

		if onFinish != nil {
			onFinish(okCount, total)
		}
	}()
}

func isHostFakeIP(ctx context.Context, host string) bool {
	if host == "" {
		return false
	}
	_, fakeNet, _ := net.ParseCIDR(fakeIPv4)
	lookupCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIP(lookupCtx, "ip4", host)
	if err != nil || len(addrs) == 0 {
		return false
	}
	return diagnosticAnswersMatch(addrs, fakeNet, true)
}

func probeServiceHTTP(ctx context.Context, item serviceTestItem) (time.Duration, int, serviceTestErrCode) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, item.URL, nil)
	if err != nil {
		return 0, 0, testErrNetwork
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")

	start := time.Now()
	resp, err := client.Do(req)
	if err == nil && (resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented) {
		// Some endpoints reject HEAD even when their front page is available.
		_ = resp.Body.Close()
		get := req.Clone(ctx)
		get.Method = http.MethodGet
		resp, err = client.Do(get)
	}
	elapsed := time.Since(start)
	if err != nil {
		return elapsed, 0, classifyServiceProbeError(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if elapsed < time.Millisecond {
		elapsed = time.Millisecond
	}
	if resp.StatusCode == http.StatusForbidden && strings.EqualFold(strings.TrimSpace(resp.Header.Get("Cf-Mitigated")), "challenge") {
		return elapsed, resp.StatusCode, testErrNone
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return elapsed, resp.StatusCode, testErrHTTP
	}
	return elapsed, resp.StatusCode, testErrNone
}

func classifyServiceProbeError(err error) serviceTestErrCode {
	if err == nil {
		return testErrNone
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return testErrTimeout
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return testErrTimeout
		}
		return testErrDNS
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return testErrTimeout
	}
	var recErr tls.RecordHeaderError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var certErr x509.CertificateInvalidError
	if errors.As(err, &recErr) || errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &certErr) {
		return testErrTLS
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "tls:") || strings.Contains(low, "handshake") || strings.Contains(low, "certificate") || strings.Contains(low, "x509:") {
		return testErrTLS
	}
	if strings.Contains(low, "timeout") || strings.Contains(low, "deadline") {
		return testErrTimeout
	}
	if strings.Contains(low, "no such host") || strings.Contains(low, "dns") {
		return testErrDNS
	}
	return testErrNetwork
}

func (d *desktop) startServiceTests() {
	var parent context.Context
	if d.controller != nil {
		d.controller.mu.Lock()
		parent = d.controller.ctx
		if d.controller.run != nil {
			parent = d.controller.run.Context
		}
		d.controller.mu.Unlock()
	}
	d.tests.start(parent, func() {
		d.dispatchUI(func() {})
	}, func(okCount, total int) {
		d.dispatchUI(func() {
			tr := d.tr()
			summary := fmt.Sprintf(tr.TestsToastDoneFmt, okCount, total)
			kind := calloutSuccess
			if okCount == 0 {
				kind = calloutError
			} else if okCount < total {
				kind = calloutWarning
			}
			logLevel := anyui.LogInfo
			if okCount < total {
				logLevel = anyui.LogWarn
			}
			d.events.add(logLevel, summary)
			d.showToast(summary, kind, 0)
		})
	})
}

func (d *desktop) stopServiceTests() {
	if d.tests.stop() {
		d.showToast(d.tr().TestsToastStopped, calloutInfo, 0)
	}
}

func (d *desktop) drawTests(u *anyui.UI, compact bool) {
	tr := d.tr()
	snap := d.tests.snapshot()
	total := len(snap.Items)
	disconnected := d.state.Phase != "ready"

	btnLabel := tr.TestsRun
	btnIcon := svgPlay
	btnStyle := btnPrimary
	if snap.Running {
		btnLabel = tr.TestsStop
		btnIcon = svgStop
		btnStyle = btnSecondary
	} else if snap.HasRun {
		btnLabel = tr.TestsRetest
		btnIcon = svgRefresh
	}

	topH := anyui.Dp(48)
	if snap.Running || snap.HasRun {
		topH += 10
	}
	if disconnected {
		topH += 18
	}
	if compact {
		topH += 36
	}

	u.DockTop(spaceMD, topH, func() {
		u.Column(8, func() {
			if compact {
				u.RowFlex(spaceSM, 32,
					anyui.FlexItem{Weight: 1, Fn: func() {
						u.RowCentered(spaceSM, 32, func() {
							u.Label(tr.TestsTitle, anyui.FontSize(fontDisplay), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary), anyui.Ellipsis())
						})
					}},
					anyui.FlexItem{FixedDp: 142, Fn: func() {
						if snap.Running || snap.HasRun {
							u.RowWith(anyui.AlignCenter, anyui.JustifyEnd, 0, 32, func() {
								d.drawTestsSummaryBadge(u, tr, snap)
							})
						}
					}},
				)
				if uiButton(u, "tests-run", btnLabel, btnStyle, false,
					anyui.FillWidth(), anyui.Height(34), anyui.FontSize(fontCaption), anyui.Icon(btnIcon)) {
					if snap.Running {
						d.stopServiceTests()
					} else {
						d.startServiceTests()
					}
				}
			} else {
				u.RowFlex(spaceMD, 36,
					anyui.FlexItem{Weight: 1, Fn: func() {
						u.RowCentered(spaceSM, 36, func() {
							u.Label(tr.TestsTitle, anyui.FontSize(fontDisplay), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary))
							if snap.Running || snap.HasRun {
								d.drawTestsSummaryBadge(u, tr, snap)
							}
						})
					}},
					anyui.FlexItem{FixedDp: 158, Fn: func() {
						u.PaddingXY(0, 1, func() {
							if uiButton(u, "tests-run", btnLabel, btnStyle, false,
								anyui.FillWidth(), anyui.Height(34), anyui.FontSize(fontCaption), anyui.Icon(btnIcon), anyui.Padding(10)) {
								if snap.Running {
									d.stopServiceTests()
								} else {
									d.startServiceTests()
								}
							}
						})
					}},
				)
			}

			if disconnected {
				u.Label(tr.TestsDisconnectedHint, anyui.FontSize(fontMicro), anyui.TextColor(uiPalette.TextMuted), anyui.FillWidth(), anyui.Ellipsis())
			}

			if (snap.Running || snap.HasRun) && total > 0 {
				progress := float32(snap.Completed) / float32(total)
				fillCol := uiPalette.Accent
				if !snap.Running {
					if snap.OKCount == total {
						fillCol = uiPalette.StatusSuccess
					} else if snap.OKCount == 0 {
						fillCol = uiPalette.StatusDanger
					} else {
						fillCol = uiPalette.StatusWarning
					}
				}
				u.ProgressBar(progress, anyui.Height(3), anyui.Radius(2), anyui.Bg(uiPalette.BgInteractive), anyui.TextColor(fillCol))
			}
		})
	}, func() {
		u.ScrollView("service-tests", func() {
			uiGroupSection(u, "", func() {
				u.Column(0, func() {
					for i, item := range snap.Items {
						if i > 0 {
							uiInsetDivider(u)
						}
						d.drawServiceTestRow(u, tr, i, item, compact)
					}
				})
			})
		}, anyui.Padding(1))
	})
}

func (d *desktop) drawTestsSummaryBadge(u *anyui.UI, tr *uiStrings, snap serviceTestSnapshot) {
	total := len(snap.Items)
	if snap.Running {
		activeIdx := min(snap.Completed+1, total)
		u.Badge(fmt.Sprintf(tr.TestsRunningFmt, activeIdx, total),
			anyui.FontSize(10), anyui.Mono(),
			anyui.Bg(uiPalette.BgInteractive), anyui.TextColor(uiPalette.TextSecondary),
			anyui.Radius(radiusXS), anyui.Padding(7))
		return
	}
	bg := uiPalette.StatusSuccessBg
	fg := uiPalette.StatusSuccessText
	if snap.OKCount == 0 {
		bg = uiPalette.StatusDangerBg
		fg = uiPalette.StatusDangerText
	} else if snap.OKCount < total {
		bg = uiPalette.StatusWarningBg
		fg = uiPalette.StatusWarningText
	}
	u.Badge(fmt.Sprintf(tr.TestsSummaryFmt, snap.OKCount, total),
		anyui.FontSize(10), anyui.Bold(),
		anyui.Bg(bg), anyui.TextColor(fg),
		anyui.Radius(radiusXS), anyui.Padding(7))
}

func (d *desktop) drawServiceTestRow(u *anyui.UI, tr *uiStrings, idx int, item serviceTestItem, compact bool) {
	rowH := anyui.Dp(31)
	padY := anyui.Dp(2)
	if compact {
		rowH = 38
		padY = 3
	}
	statusText := tr.TestsIdle
	statusCol := uiPalette.TextMuted
	dotCol := uiPalette.BorderHover

	switch item.Status {
	case testStatusPending:
		statusText = tr.TestsPending
		statusCol = uiPalette.TextMuted
		dotCol = uiPalette.BorderHover
	case testStatusRunning:
		statusText = tr.TestsChecking
		statusCol = uiPalette.StatusWarningText
		dotCol = uiPalette.StatusWarning
	case testStatusOK:
		ms := item.Latency.Milliseconds()
		if ms < 1 {
			ms = 1
		}
		if item.Challenge {
			statusText = fmt.Sprintf("403 CF · %d ms", ms)
			statusCol = uiPalette.StatusWarningText
			dotCol = uiPalette.StatusWarning
		} else {
			statusText = fmt.Sprintf(tr.TestsLatencyFmt, ms)
			statusCol = uiPalette.StatusSuccessText
			dotCol = uiPalette.StatusSuccess
		}
		if item.ViaTUN {
			statusText += " · TUN"
		}
	case testStatusFail:
		statusCol = uiPalette.StatusDangerText
		dotCol = uiPalette.StatusDanger
		switch item.ErrCode {
		case testErrTimeout:
			statusText = tr.TestsErrTimeout
		case testErrDNS:
			statusText = tr.TestsErrDNS
		case testErrTLS:
			statusText = tr.TestsErrTLS
		case testErrHTTP:
			statusText = fmt.Sprintf("HTTP %d", item.HTTPCode)
		default:
			statusText = tr.TestsErrNetwork
		}
	}

	u.PaddingXY(14, padY, func() {
		u.RowFlex(spaceSM, rowH,
			anyui.FlexItem{FixedDp: 18, Fn: func() {
				if item.Status == testStatusRunning && d.windowIsVisible() {
					u.RowCentered(0, rowH, func() {
						u.Spinner(fmt.Sprintf("test-spin-%d", idx), 13, anyui.TextColor(uiPalette.StatusWarning))
					})
				} else {
					u.CanvasView(func(c *anyui.Canvas, area anyui.Rect) {
						cx := float32(area.X) + float32(area.W)/2
						cy := float32(area.Y) + float32(area.H)/2
						c.FillCircle(cx, cy, u.ScaleF(3.5), dotCol)
					}, anyui.Width(18), anyui.Height(rowH))
				}
			}},
			anyui.FlexItem{Weight: 1, Fn: func() {
				if compact {
					u.RowCentered(0, rowH, func() {
						u.Column(1, func() {
							u.Label(item.Name, anyui.FontSize(fontBody), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary), anyui.Ellipsis())
							u.Label(item.Host, anyui.FontSize(fontMicro), anyui.Mono(), anyui.TextColor(uiPalette.TextMuted), anyui.Ellipsis())
						})
					})
				} else {
					u.RowFlex(spaceSM, rowH,
						anyui.FlexItem{FixedDp: 120, Fn: func() {
							u.RowCentered(0, rowH, func() {
								u.Label(item.Name, anyui.FontSize(fontBody), anyui.Bold(), anyui.TextColor(uiPalette.TextPrimary), anyui.Ellipsis())
							})
						}},
						anyui.FlexItem{Weight: 1, Fn: func() {
							u.RowCentered(0, rowH, func() {
								u.Label(item.Host, anyui.FontSize(fontMicro), anyui.Mono(), anyui.TextColor(uiPalette.TextMuted), anyui.Ellipsis())
							})
						}},
					)
				}
			}},
			anyui.FlexItem{FixedDp: 112, Fn: func() {
				u.RowCentered(0, rowH, func() {
					opts := []anyui.Option{anyui.FontSize(fontCaption), anyui.TextColor(statusCol), anyui.FillWidth(), anyui.TextAlignRight()}
					if item.Status == testStatusOK {
						opts = append(opts, anyui.Mono(), anyui.Bold())
					}
					u.Label(statusText, opts...)
				})
			}},
		)
	})
}
