// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xalanawer/net-bridge/internal/sniauth"
)

const selfHostSNITag = "self-hosted-sni"

func sniOutbound(p *hysteriaProfile) (map[string]any, error) {
	_, pem, err := parseHysteriaCertificate(p.Certificate, p.ServerName)
	if err != nil {
		return nil, err
	}
	name, token, ok := sniauth.Credentials(p.Password)
	if !ok {
		return nil, errors.New("неверный ключ SNI-релея")
	}
	return map[string]any{
		"type": "http", "tag": selfHostSNITag, "server": p.Server, "server_port": p.Port,
		"username": name, "password": token,
		"tls": map[string]any{"enabled": true, "server_name": p.ServerName, "certificate": pem, "min_version": "1.3", "alpn": []string{"http/1.1"}},
	}, nil
}

// Discover the separately installed TCP service without exposing the account
// to unrelated services that happen to use the same port number as UDP.
func probeSNI(ctx context.Context, p *hysteriaProfile) bool {
	ctx, cancel := context.WithTimeout(ctx, 2400*time.Millisecond)
	defer cancel()
	cert, _, err := parseHysteriaCertificate(p.Certificate, p.ServerName)
	if err != nil {
		return false
	}
	name, token, ok := sniauth.Credentials(p.Password)
	if !ok {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	dialer := tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: p.ServerName, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}}
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(p.Server, strconv.Itoa(p.Port)))
	if err != nil {
		return false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	auth := base64.StdEncoding.EncodeToString([]byte(name + ":" + token))
	if _, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", sniauth.Target, sniauth.Target, auth); err != nil {
		return false
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 8192)), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200 && resp.Header.Get(sniauth.Marker) == "1"
}

const sniUnavailable = "SNI-релей недоступен. Для списка DNS используется Hysteria 2."
const sniLimited = "Для ключа с лимитом скорости список DNS обслуживает Hysteria 2."

func (c *config) selectSNI(ctx context.Context) string {
	c.sniRelay = nil
	if c.Access == nil {
		return ""
	}
	dns, _ := domainRules(c.DNSDomains)
	proxy, _ := domainRules(c.ProxyDomains)
	if len(pruneExactAgainstSuffixes(dns, proxy)) == 0 {
		return ""
	}
	if c.Access.MaxUpMbps > 0 || c.Access.MaxDownMbps > 0 {
		return sniLimited
	}
	for _, a := range []*managedAccess{c.Access, c.BackupAccess} {
		if a == nil || a.MaxUpMbps > 0 || a.MaxDownMbps > 0 || a.validate() != nil {
			continue
		}
		// A single dropped SYN or TLS handshake must not select Hysteria
		// for the whole session. Bound both attempts together per endpoint.
		check, cancel := context.WithTimeout(ctx, 3*time.Second)
		first, stop := context.WithTimeout(check, 1500*time.Millisecond)
		ok := probeSNI(first, &a.Server)
		stop()
		if !ok && check.Err() == nil {
			select {
			case <-time.After(100 * time.Millisecond):
				ok = probeSNI(check, &a.Server)
			case <-check.Done():
			}
		}
		cancel()
		if ok {
			c.sniRelay = &a.Server
			return ""
		}
	}
	return sniUnavailable
}

// Insert before both FakeIP and sniffed selected-domain rules. A Proxy
// match takes priority, including when a parent suffix overlaps DNS.
func splitSNIRules(hasProxy, allowQUIC bool) []map[string]any {
	type fields = map[string]any
	var rules []fields
	if hasProxy {
		rules = append(rules, fields{"rule_set": []string{ruleSetProxy}, "network": "tcp", "action": "route", "outbound": selfHostOutboundTag})
		if allowQUIC {
			rules = append(rules, fields{"rule_set": []string{ruleSetProxy}, "network": "udp", "port": 443, "action": "route", "outbound": selfHostOutboundTag})
		}
	}
	target, _, _ := strings.Cut(sniauth.Target, ":")
	return append(rules,
		fields{"rule_set": []string{ruleSetDNS}, "network": "tcp", "port": 443, "action": "route", "outbound": selfHostSNITag, "override_address": target},
		fields{"rule_set": []string{ruleSetDNS}, "network": "udp", "port": 443, "action": "reject", "no_drop": true})
}
