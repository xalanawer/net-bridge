// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestServiceProbeStatus(t *testing.T) {
	for _, tc := range []struct {
		head, get, code int
		want            serviceTestErrCode
	}{{200, 0, 200, testErrNone}, {204, 0, 204, testErrNone}, {302, 0, 302, testErrNone}, {403, 0, 403, testErrHTTP}, {429, 0, 429, testErrHTTP}, {451, 0, 451, testErrHTTP}, {503, 0, 503, testErrHTTP}, {405, 200, 200, testErrNone}, {501, 403, 403, testErrHTTP}} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodHead {
				w.WriteHeader(tc.head)
			} else if r.Method == http.MethodGet && tc.get != 0 {
				w.WriteHeader(tc.get)
			} else {
				t.Errorf("unexpected method %s", r.Method)
				w.WriteHeader(500)
			}
		}))
		_, code, detail := probeServiceHTTP(t.Context(), serviceTestItem{URL: server.URL})
		server.Close()
		if code != tc.code || detail != tc.want {
			t.Errorf("HEAD %d, GET %d: got %d,%v", tc.head, tc.get, code, detail)
		}
	}
}
