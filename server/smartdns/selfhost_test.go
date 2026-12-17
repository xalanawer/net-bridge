// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xalanawer/net-bridge/internal/sniauth"
)

func TestSelfHostSNIGate(t *testing.T) {
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	name, token, _ := sniauth.Credentials("owner:" + strings.Repeat("x", 36))
	auth := base64.StdEncoding.EncodeToString([]byte(name + ":" + token))
	gate := &selfHostIngress{tlsConfig: &tls.Config{Certificates: fixture.TLS.Certificates, MinVersion: tls.VersionTLS13}, tokens: map[string]string{name: token}}
	for _, tc := range []struct {
		name, target, auth string
		want               bool
	}{
		{"correct", sniauth.Target, auth, true},
		{"wrong-secret", sniauth.Target, "bm9uZTpub25l", false},
		{"other-target", "example.com:443", auth, false},
		{"local-service", "127.0.0.1:28054", auth, false},
		{"header-limit", sniauth.Target, strings.Repeat("a", 9000), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			done := make(chan bool, 1)
			go func() {
				conn, err := l.Accept()
				if err != nil {
					done <- false
					return
				}
				defer conn.Close()
				stream := gate.authorize(t.Context(), conn)
				if stream == nil {
					done <- false
					return
				}
				sni, _, err := readHello(t.Context(), stream)
				done <- err == nil && sni == "example.com"
			}()
			outer := fixture.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			conn, err := tls.Dial("tcp", l.Addr().String(), outer)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", tc.target, tc.target, tc.auth)
			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
			if tc.want {
				if err != nil || resp.StatusCode != 200 || resp.Header.Get(sniauth.Marker) != "1" {
					t.Fatal("expected authenticated relay", err)
				}
				_ = tls.Client(conn, &tls.Config{ServerName: "example.com"}).Handshake()
			} else if err == nil {
				t.Fatal("unexpected response to rejected request")
			}
			if got := <-done; got != tc.want {
				t.Fatal("wrong authorization result", got)
			}
		})
	}
}
