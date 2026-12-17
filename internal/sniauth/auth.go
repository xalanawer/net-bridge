// SPDX-License-Identifier: GPL-3.0-or-later

// Package sniauth describes the fixed TLS ingress to the Self-Hosted SNI relay.
package sniauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const Target = "sni.invalid:443"
const Marker = "NetBridge-SNI"

// The TCP ingress never receives the client's reusable Hysteria password.
func Credentials(account string) (string, string, bool) {
	name, password, ok := strings.Cut(account, ":")
	if !ok || name == "" || len(password) < 24 || len(password) > 128 {
		return "", "", false
	}
	mac := hmac.New(sha256.New, []byte(password))
	mac.Write([]byte("NetBridge/SNI/v1/" + name))
	return name, hex.EncodeToString(mac.Sum(nil)), true
}
