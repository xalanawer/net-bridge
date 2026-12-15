// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/net/publicsuffix"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const accessKeyPrefix = "netbridge://v1/"
const maxAccessKeySize = 96 << 10
const selfHostDNSPort = 28054
const selfHostOutboundTag = "self-hosted"

var reservedIPv4Blocks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var reservedIPv6Blocks = []netip.Prefix{
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalIPv6Prefix = netip.MustParsePrefix("2000::/3")

var guestNamePattern = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,30}$")

var errGuestKeyExpired = errors.New("срок действия гостевого ключа NetBridge истёк")

type managedAccess struct {
	Server       hysteriaProfile `json:"server"`
	DNSDomains   string          `json:"dnsDomains"`
	ProxyDomains string          `json:"proxyDomains"`
	ExpiresAt    string          `json:"expiresAt,omitempty"`
	MaxUpMbps    int             `json:"maxUpMbps,omitempty"`
	MaxDownMbps  int             `json:"maxDownMbps,omitempty"`
}

func isPublicUnicastIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	if addr.Is4() {
		for _, block := range reservedIPv4Blocks {
			if block.Contains(addr) {
				return false
			}
		}
		return true
	}
	if !globalIPv6Prefix.Contains(addr) {
		return false
	}
	for _, block := range reservedIPv6Blocks {
		if block.Contains(addr) {
			return false
		}
	}
	return true
}

func publicServerIP(value string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || !addr.Is4() || !isPublicUnicastIP(addr) {
		return "", errors.New("укажите публичный IPv4 сервера")
	}
	return addr.String(), nil
}

func (access managedAccess) validate() error {
	address, err := publicServerIP(access.Server.Server)
	if err != nil {
		return err
	}
	if address != access.Server.ServerName {
		return errors.New("ключ не привязан к IPv4 сервера")
	}
	name, password, ok := strings.Cut(access.Server.Password, ":")
	if !ok || (name != "owner" && name != "friend" && !(strings.HasPrefix(name, "guest-") && guestNamePattern.MatchString(strings.TrimPrefix(name, "guest-")))) || len(password) < 24 || len(password) > 128 {
		return errors.New("некорректные данные доступа в ключе")
	}
	if _, err := hysteriaOutbound(&access.Server, selfHostOutboundTag); err != nil {
		return err
	}
	if access.ExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, access.ExpiresAt)
		if err != nil {
			return errors.New("некорректный срок действия гостевого ключа")
		}
		if time.Now().After(exp) {
			return errGuestKeyExpired
		}
	}
	if access.MaxUpMbps < 0 || access.MaxUpMbps > 100000 || access.MaxDownMbps < 0 || access.MaxDownMbps > 100000 {
		return errors.New("некорректный лимит скорости в гостевом ключе")
	}
	if _, err := domainRules(access.DNSDomains); err != nil {
		return fmt.Errorf("DNS и SNI: %w", err)
	}
	if _, err := domainRules(access.ProxyDomains); err != nil {
		return fmt.Errorf("список Proxy: %w", err)
	}
	return nil
}

func encodeAccessKey(access managedAccess) (string, error) {
	if err := access.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(access)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	if len(raw) > maxAccessKeySize {
		return "", errors.New("слишком большой ключ NetBridge")
	}
	var data bytes.Buffer
	writer := gzip.NewWriter(&data)
	_, writeErr := writer.Write(raw)
	if err := errors.Join(writeErr, writer.Close()); err != nil {
		return "", err
	}
	return accessKeyPrefix + base64.RawURLEncoding.EncodeToString(data.Bytes()), nil
}

func decodeAccessKey(value string) (managedAccess, error) {
	var access managedAccess
	invalid := errors.New("некорректный ключ NetBridge")
	payload, ok := strings.CutPrefix(strings.TrimSpace(value), accessKeyPrefix)
	if !ok || len(payload) > maxAccessKeySize*2 {
		return access, invalid
	}
	zipped, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil {
		return access, invalid
	}
	reader, err := gzip.NewReader(bytes.NewReader(zipped))
	if err != nil {
		return access, invalid
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, maxAccessKeySize+1))
	if err != nil || len(data) > maxAccessKeySize {
		return access, invalid
	}
	defer clear(data)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&access); err != nil || decoder.Decode(new(any)) != io.EOF {
		return access, invalid
	}
	return access, access.validate()
}

var defaultDiscordDomains = []string{
	"discord.com",
	"discord.gg",
	"discord.media",
	"discord.co",
	"dis.gd",
	"discordapp.com",
	"discordapp.net",
	"discordcdn.com",
	"discordstatus.com",
	"daveprotocol.com",
}

func selfHostedProxyDomains(profile config) string {
	rules, err := domainRules(profile.ProxyDomains)
	if err != nil {
		return profile.ProxyDomains
	}
	var missing []string
	for _, host := range defaultDiscordDomains {
		if !matchesDomain(host, rules) {
			missing = append(missing, host)
		}
	}
	if len(missing) == 0 {
		return profile.ProxyDomains
	}
	return strings.TrimSpace(profile.ProxyDomains + "\n\n# Discord\n" + strings.Join(missing, "\n"))
}

func invitationDomains(value string) string {
	rules, err := domainRules(value)
	if err != nil {
		return ""
	}
	return strings.Join(pruneDomainSuffixes(rules), "\n")
}

func reviewInvitation(access managedAccess) ([]string, error) {
	if strings.HasPrefix(access.Server.Password, "owner:") {
		return nil, errors.New("для импорта нужен гостевой ключ")
	}
	dns, _ := domainRules(access.DNSDomains)
	proxy, _ := domainRules(access.ProxyDomains)
	all := pruneDomainSuffixes(append(dns, proxy...))
	for _, host := range all {
		if suffix, icann := publicsuffix.PublicSuffix(host); icann && suffix == host {
			return nil, errors.New("ключ содержит публичный суффикс. Выберите «Только подключение»")
		}
	}
	return all, nil
}
