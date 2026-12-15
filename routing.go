// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

const connectivityCheckURL = "https://www.gstatic.com/generate_204"

var proxyProbeURLs = []string{
	connectivityCheckURL,
	"https://example.com/",
	"https://example.net/",
}

func verifyProxy(ctx context.Context, c config) error {
	upstream := &url.URL{Scheme: "http", Host: loopback(c.HTTPPort)}
	transport := &http.Transport{Proxy: http.ProxyURL(upstream)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	var lastErr error
	for _, target := range proxyProbeURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return err
			}
			continue
		}
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			return nil
		}
		lastErr = fmt.Errorf("%s вернул HTTP %d", req.URL.Hostname(), resp.StatusCode)
	}
	return lastErr
}
