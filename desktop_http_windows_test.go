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
		cfChallenge     bool
		want            serviceTestErrCode
	}{
		{200, 0, 200, false, testErrNone},
		{204, 0, 204, false, testErrNone},
		{302, 0, 302, false, testErrNone},
		{403, 0, 403, false, testErrHTTP},
		{403, 0, 403, true, testErrNone},
		{429, 0, 429, false, testErrHTTP},
		{451, 0, 451, false, testErrHTTP},
		{503, 0, 503, false, testErrHTTP},
		{405, 200, 200, false, testErrNone},
		{501, 403, 403, false, testErrHTTP},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tc.cfChallenge {
				w.Header().Set("Cf-Mitigated", "challenge")
			}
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
			t.Errorf("HEAD %d, GET %d (cf=%t): got %d,%v", tc.head, tc.get, tc.cfChallenge, code, detail)
		}
	}
}
