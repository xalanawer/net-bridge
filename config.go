// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

//go:embed client.example.json
var exampleConfig []byte

const (
	currentConfigSchema = 1
	maxProfileBytes     = 4 << 20
	maxDomainBytes      = 32768
)

type config struct {
	DisableDiscordProcess bool           `json:"disableDiscordProcess,omitempty"`
	Version               int            `json:"schemaVersion,omitempty"`
	KeepSystemProxy       bool           `json:"keepSystemProxy,omitempty"`
	LockLocalProxy        bool           `json:"lockLocalProxy,omitempty"`
	StrictSelected        bool           `json:"strictSelected,omitempty"`
	MTU                   int            `json:"mtu,omitempty"`
	SniffTimeoutMS        int            `json:"sniffTimeoutMs,omitempty"`
	ExtraSniffPorts       []int          `json:"extraSniffPorts,omitempty"`
	AllowedTCPPorts       []int          `json:"allowedTcpPorts,omitempty"`
	RouteProcesses        []string       `json:"routeProcesses,omitempty"`
	RouteCIDRs            []string       `json:"routeCidrs,omitempty"`
	UpMbps                int            `json:"upMbps,omitempty"`
	DownMbps              int            `json:"downMbps,omitempty"`
	BackupAccessID        string         `json:"backupAccessId,omitempty"`
	BackupAccess          *managedAccess `json:"-"`
	localSecret           string
	sniRelay              *hysteriaProfile // Chosen only after an authenticated preflight, never trusted from JSON.
	logRoutes             bool             // Active worker only. Never imported from a profile or guest key.
	fakePool4, fakePool6  string
	Transport             string `json:"transport"`
	HTTPSProxy            string `json:"httpsProxy"`
	HTTPPort              int    `json:"httpPort"`
	SOCKSPort             int    `json:"socksPort"`
	DNSEnabled            bool   `json:"dnsEnabled"`

	DoH string `json:"doh"`

	DoHIP string `json:"dohIP"`

	DNSDomains             string           `json:"dnsDomains"`
	ProxyDomains           string           `json:"proxyDomains"`
	UDPEnabled             bool             `json:"udpEnabled"`
	HTTP3Enabled           bool             `json:"http3Enabled"`
	UDP                    *hysteriaProfile `json:"-"`
	DiscordUDP             *hysteriaProfile `json:"-"`
	AccessID               string           `json:"accessId,omitempty"`
	Access                 *managedAccess   `json:"-"`
	Profiles               []keyProfileMeta `json:"profiles,omitempty"`
	SetupRequired          bool             `json:"setupRequired,omitempty"`
	PublishedPolicyHash    string           `json:"publishedPolicyHash,omitempty"`
	PublishedPolicyVersion uint64           `json:"publishedPolicyVersion,omitempty"`
}

type keyProfileMeta struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Server          string `json:"server"`
	Port            int    `json:"port"`
	AddedAt         string `json:"addedAt,omitempty"`
	LastConnectedAt string `json:"lastConnectedAt,omitempty"`
	BytesRx         uint64 `json:"bytesRx,omitempty"`
	BytesTx         uint64 `json:"bytesTx,omitempty"`
	IsOwner         *bool  `json:"isOwner,omitempty"`
}

func normalizeProfileName(raw, fallback string) string {
	cleaned := strings.Join(strings.Fields(raw), " ")
	if cleaned == "" {
		cleaned = strings.Join(strings.Fields(fallback), " ")
	}
	runes := []rune(cleaned)
	if len(runes) > 48 {
		cleaned = strings.TrimSpace(string(runes[:48]))
	}
	return cleaned
}

func (c *config) findProfile(id string) *keyProfileMeta {
	for i := range c.Profiles {
		if c.Profiles[i].ID == id {
			return &c.Profiles[i]
		}
	}
	return nil
}

func (c *config) upsertProfile(meta keyProfileMeta) {
	if meta.ID == "" {
		return
	}
	for i := range c.Profiles {
		if c.Profiles[i].ID == meta.ID {
			if meta.Name != "" {
				c.Profiles[i].Name = meta.Name
			}
			if meta.Server != "" {
				c.Profiles[i].Server = meta.Server
			}
			if meta.Port > 0 {
				c.Profiles[i].Port = meta.Port
			}
			if meta.AddedAt != "" && c.Profiles[i].AddedAt == "" {
				c.Profiles[i].AddedAt = meta.AddedAt
			}
			if meta.LastConnectedAt != "" {
				c.Profiles[i].LastConnectedAt = meta.LastConnectedAt
			}
			if meta.BytesRx > c.Profiles[i].BytesRx {
				c.Profiles[i].BytesRx = meta.BytesRx
			}
			if meta.BytesTx > c.Profiles[i].BytesTx {
				c.Profiles[i].BytesTx = meta.BytesTx
			}
			if meta.IsOwner != nil {
				v := *meta.IsOwner
				c.Profiles[i].IsOwner = &v
			}
			return
		}
	}
	c.Profiles = append(c.Profiles, meta)
}

type hysteriaProfile struct {
	Server      string `json:"server"`
	Port        int    `json:"port"`
	ServerName  string `json:"serverName"`
	Certificate string `json:"certificate"`
	Password    string `json:"password"`
}

func loadConfig(path string) (config, error) {
	var c config
	if err := json.Unmarshal(exampleConfig, &c); err != nil {
		return c, err
	}
	var err error
	c.DNSDomains, err = defaultDNSDomains()
	if err != nil {
		return c, err
	}
	c.ProxyDomains = strings.TrimSpace(proxyPreset)
	data, err := readRegularFileSafe(path, maxProfileBytes)
	if errors.Is(err, os.ErrNotExist) {
		c.Transport = "global"
		c.DNSEnabled = true
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer clear(data)
	return decodeProfile(data, c)
}

func decodeProfile(data []byte, c config) (config, error) {
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(data) == 0 || data[0] != '{' || !utf8.Valid(data) {
		return config{}, errors.New("профиль должен быть объектом JSON в UTF-8")
	}
	profile := struct {
		*config
		Domains *string `json:"domains"`
	}{config: &c}
	if err := json.Unmarshal(data, &profile); err != nil {
		return config{}, fmt.Errorf("ошибка чтения профиля: %w", err)
	}
	if c.Version > currentConfigSchema || c.Version < 0 {
		return config{}, errors.New("неподдерживаемая версия профиля NetBridge")
	}
	if len(c.DNSDomains) > maxDomainBytes || len(c.ProxyDomains) > maxDomainBytes {
		return config{}, errors.New("список доменов слишком длинный")
	}
	return migrateLegacyProfile(c, profile.Domains)
}

// migrateLegacyProfile upgrades schemaVersion 0 profiles to currentConfigSchema
// while preserving exact vs suffix DNS rules and ignoring obsolete v0 fields.
func migrateLegacyProfile(c config, legacyDomains *string) (config, error) {
	c.Transport = "global"
	c.DNSEnabled = true
	if c.DoH == "https://1.1.1.1/dns-query" {
		c.DoH = ""
	}
	if legacyDomains != nil && c.ProxyDomains == strings.TrimSpace(proxyPreset) {
		const oldDefault = "chatgpt.com\nopenai.com\nclaude.ai\nanthropic.com\ngemini.google.com\nantigravity.google\nyoutube.com\nyoutu.be\ngooglevideo.com\nytimg.com\ndiscord.com\ndiscord.gg\ndiscordapp.com\ntelegram.org\nt.me"
		if strings.TrimSpace(*legacyDomains) != oldDefault {
			_, dnsRules, _ := parseDomainRules(c.DNSDomains)
			proxyRules, _ := domainRules(c.ProxyDomains)
			legacy, err := domainRules(*legacyDomains)
			if err != nil {
				return c, fmt.Errorf("прежний список доменов: %w", err)
			}
			covered := make(map[string]struct{}, len(dnsRules)+len(proxyRules)+len(legacy))
			for _, rule := range dnsRules {
				covered[rule] = struct{}{}
			}
			for _, rule := range proxyRules {
				covered[rule] = struct{}{}
			}
			for _, name := range legacy {
				if !coveredBySuffix(name, covered) {
					proxyRules = append(proxyRules, name)
					covered[name] = struct{}{}
				}
			}
			c.ProxyDomains = strings.Join(proxyRules, "\n")
			if len(c.ProxyDomains) > maxDomainBytes {
				return config{}, errors.New("список доменов слишком длинный")
			}
		}
	}
	return c, nil
}

func saveConfig(path string, c config) error {
	c.Version = currentConfigSchema
	c.Transport = "global"
	c.DNSEnabled = true
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	defer clear(data)
	if len(data)+1 > maxProfileBytes || len(c.DNSDomains) > maxDomainBytes || len(c.ProxyDomains) > maxDomainBytes {
		return errors.New("профиль превышает допустимый размер")
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".netbridge-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	_, writeErr := temp.Write(append(data, '\n'))
	syncErr := temp.Sync()
	if err = errors.Join(writeErr, syncErr, temp.Close()); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

func (c config) validate() error {
	if c.SetupRequired {
		return errors.New("сначала настройте подключение NetBridge")
	}
	c.Transport = "global"
	raw, err := c.tunnelConfig(0, true)
	clear(raw)
	return err
}

func parseDoH(value string) (*url.URL, error) {
	doh, err := url.Parse(value)
	if err != nil || doh.Scheme != "https" || doh.Hostname() == "" ||
		doh.User != nil || doh.Fragment != "" || doh.RawQuery != "" {
		return nil, errors.New("укажите HTTPS-адрес своего DNS-over-HTTPS сервера")
	}
	return doh, nil
}

// parseDomainRules preserves the exact/suffix distinction for SmartDNS.
func parseDomainRules(value string) (exact, suffix []string, err error) {
	return collectDomainRules(value, true)
}

// domainRules treats both forms as suffixes for the proxy and self-hosted relay.
func domainRules(value string) ([]string, error) {
	rules, _, err := collectDomainRules(value, false)
	return rules, err
}

func collectDomainRules(value string, split bool) (exact, suffix []string, err error) {
	if len(value) > maxDomainBytes {
		return nil, nil, errors.New("список доменов слишком длинный")
	}
	// The publication script iterates both fields, including empty lists.
	exact, suffix = []string{}, []string{}
	// Track both forms in one table. Limit preallocation for blank/comment-only input.
	seen := make(map[string]uint8, min(strings.Count(value, "\n")+1, len(value)/4))
	lineNumber := 0
	for line := range strings.SplitSeq(value, "\n") {
		lineNumber++
		raw := strings.TrimSpace(line)
		if raw == "" || raw[0] == '#' {
			continue
		}
		host, wild := strings.CutPrefix(raw, "*.")
		host = strings.TrimSuffix(host, ".")
		if !validDomainHost(host) {
			// A pasted URL or key can contain credentials. Never echo it into a log.
			return nil, nil, fmt.Errorf("некорректный домен в строке %d", lineNumber)
		}
		host = strings.ToLower(host)
		mask := uint8(1)
		if split && wild {
			mask = 2
		}
		if seen[host]&mask != 0 {
			continue
		}
		seen[host] |= mask
		if split && wild {
			suffix = append(suffix, host)
		} else {
			exact = append(exact, host)
		}
	}
	return exact, suffix, nil
}

func validDomainHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	numeric := true
	lastHasLetter := false
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		lastHasLetter = false
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= '0' && c <= '9':
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
				numeric = false
				lastHasLetter = true
			case c == '-':
				numeric = false
			default:
				return false
			}
		}
	}
	return lastHasLetter && (!numeric || net.ParseIP(host) == nil)
}

func loopback(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}
