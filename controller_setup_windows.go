// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func isReinstallConfirmation(value string) bool {
	v := strings.TrimSpace(value)
	return v == "ПЕРЕУСТАНОВИТЬ" || v == "REINSTALL"
}

func isRemoveConfirmation(value string) bool {
	v := strings.TrimSpace(value)
	return v == "УДАЛИТЬ" || v == "DELETE"
}

type setupStatus struct {
	guestSummary       string
	personal           bool
	personalKey        string
	ID                 uint64                `json:"id"`
	Message            string                `json:"message"`
	Error              string                `json:"error"`
	Fingerprint        string                `json:"fingerprint"`
	Installation       *selfHostInstallation `json:"installation,omitempty"`
	Complete           bool                  `json:"complete"`
	eraseLocal         bool
	deleteProfileID    string
	profileName        string
	keepActive         bool
	resumeLegacy       bool
	shareOnly          bool
	rotateInvite       bool
	rotateCert         bool
	alreadyPersisted   bool
	manualFirewallPort int
	unverified         bool
	importedKey        bool
}

type profileListItem struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Server          string `json:"server"`
	Port            int    `json:"port"`
	AddedAt         string `json:"addedAt,omitempty"`
	LastConnectedAt string `json:"lastConnectedAt,omitempty"`
	BytesRx         uint64 `json:"bytesRx"`
	BytesTx         uint64 `json:"bytesTx"`
	Active          bool   `json:"active"`
	IsOwner         bool   `json:"isOwner"`
}

type profileView struct {
	Profile             config            `json:"profile"`
	Path                string            `json:"path"`
	PresetHost          string            `json:"presetHost"`
	ActiveProfileName   string            `json:"activeProfileName,omitempty"`
	ActiveLastConnected string            `json:"activeLastConnected,omitempty"`
	ActiveBytesRx       uint64            `json:"activeBytesRx,omitempty"`
	ActiveBytesTx       uint64            `json:"activeBytesTx,omitempty"`
	Profiles            []profileListItem `json:"profiles,omitempty"`
	DomainCatalog       string            `json:"domainServices"`
	NeedsSetup          bool              `json:"needsSetup"`
	ExpiredOwner        bool
	CanShare            bool   `json:"canShare"`
	CanPrepareShare     bool   `json:"canPrepareShare"`
	RelayPort           int    `json:"relayPort"`
	TestClient          bool   `json:"testClient"`
	CertNotAfter        string `json:"certNotAfter,omitempty"`
	CertExpiringSoon    bool   `json:"certExpiringSoon,omitempty"`
}

func (a *controller) viewProfile() (profileView, error) {
	a.mu.Lock()
	profilePath := a.profile
	workDir := a.work
	preset := a.preset
	testClient := a.testID != ""
	unsavedRx := a.trafficUnsavedRx
	unsavedTx := a.trafficUnsavedTx
	connectedAt := a.state.ConnectedAt
	a.mu.Unlock()

	profile, err := loadConfig(profilePath)
	if err != nil {
		return profileView{}, err
	}
	profile.Transport = "global"
	profile.DNSEnabled = true
	view := profileView{Profile: profile, Path: profilePath, DomainCatalog: domainServices, TestClient: testClient}
	if profile.SetupRequired {
		view.NeedsSetup = true
		return view, nil
	}
	var activeSaved storedAccess
	activeSavedErr := errors.New("no active access")
	var migratedProfiles []keyProfileMeta
	if profile.AccessID != "" {
		activeSaved, activeSavedErr = loadStoredAccess(workDir, profile.AccessID)
		view.ExpiredOwner = errors.Is(activeSavedErr, errCertificateExpired) && activeSaved.Invite != "" && strings.HasPrefix(activeSaved.Connection.Server.Password, "owner:")
		view.NeedsSetup = activeSavedErr != nil && !view.ExpiredOwner
		view.CanShare = activeSavedErr == nil && activeSaved.Invite != ""
		view.PresetHost = activeSaved.Connection.Server.Server
		view.RelayPort = activeSaved.Connection.Server.Port
		if activeSavedErr == nil || view.ExpiredOwner {
			if cert, _, certErr := parseHysteriaCertificate(activeSaved.Connection.Server.Certificate, activeSaved.Connection.Server.ServerName); certErr == nil || (cert != nil && view.ExpiredOwner) {
				view.CertNotAfter = cert.NotAfter.UTC().Format("2006-01-02")
				view.CertExpiringSoon = time.Until(cert.NotAfter) < 90*24*time.Hour
			}
			// Seamlessly migrate legacy single-key profiles into the multi-key list.
			if profile.findProfile(profile.AccessID) == nil {
				fallback := net.JoinHostPort(activeSaved.Connection.Server.Server, fmt.Sprintf("%d", activeSaved.Connection.Server.Port))
				owner := activeSaved.Invite != ""
				profile.upsertProfile(keyProfileMeta{
					ID:      profile.AccessID,
					Name:    fallback,
					Server:  activeSaved.Connection.Server.Server,
					Port:    activeSaved.Connection.Server.Port,
					IsOwner: &owner,
				})
				migratedProfiles = append([]keyProfileMeta(nil), profile.Profiles...)
				view.Profile = profile
			}
		}
	} else {
		effective := a.effectiveConfigFrom(profile, workDir, preset)
		view.NeedsSetup = effective.DoH == "" || effective.HTTPSProxy == ""
		if !view.NeedsSetup {
			_, err := loadLegacyShare(workDir, profile.DoHIP)
			view.CanShare = err == nil
			view.CanPrepareShare = !view.CanShare && legacyShareID(profile.DoHIP) != ""
		}
		if upstream, err := url.Parse(effective.HTTPSProxy); err == nil {
			view.PresetHost = upstream.Host
		}
	}
	for _, meta := range profile.Profiles {
		isActive := meta.ID == profile.AccessID
		srv := meta.Server
		port := meta.Port
		isOwner := false
		if isActive {
			if activeSavedErr == nil || view.ExpiredOwner {
				srv = activeSaved.Connection.Server.Server
				port = activeSaved.Connection.Server.Port
				isOwner = activeSaved.Invite != ""
			}
		} else if meta.IsOwner != nil && srv != "" && port > 0 {
			// Avoid running DPAPI CryptUnprotectData on every inactive profile during UI refresh.
			if _, statErr := os.Lstat(filepath.Join(workDir, "keys", meta.ID+".dpapi")); statErr != nil {
				continue
			}
			isOwner = *meta.IsOwner
		} else {
			saved, loadErr := loadManagedOwner(workDir, meta.ID)
			if loadErr != nil {
				continue
			}
			srv = saved.Connection.Server.Server
			port = saved.Connection.Server.Port
			isOwner = saved.Invite != ""
		}
		rx, tx := meta.BytesRx, meta.BytesTx
		lastConn := meta.LastConnectedAt
		if isActive {
			rx += unsavedRx
			tx += unsavedTx
			if connectedAt != "" {
				lastConn = connectedAt
			}
		}
		name := normalizeProfileName(meta.Name, net.JoinHostPort(srv, fmt.Sprintf("%d", port)))
		item := profileListItem{
			ID:              meta.ID,
			Name:            name,
			Server:          srv,
			Port:            port,
			AddedAt:         meta.AddedAt,
			LastConnectedAt: lastConn,
			BytesRx:         rx,
			BytesTx:         tx,
			Active:          isActive,
			IsOwner:         isOwner,
		}
		view.Profiles = append(view.Profiles, item)
		if isActive {
			view.ActiveProfileName = item.Name
			view.ActiveLastConnected = item.LastConnectedAt
			view.ActiveBytesRx = item.BytesRx
			view.ActiveBytesTx = item.BytesTx
		}
	}
	if len(migratedProfiles) > 0 {
		a.mu.Lock()
		if a.config.AccessID == profile.AccessID && len(a.config.Profiles) == 0 {
			a.config.Profiles = migratedProfiles
		}
		a.mu.Unlock()
	}
	return view, nil
}

func (a *controller) shareAccessKey() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.config
	var guest managedAccess
	var err error
	if c.SetupRequired {
		return "", errors.New("сначала настройте подключение NetBridge")
	}
	if c.AccessID == "" {
		guest, err = a.legacyShare(c.DoHIP)
	} else {
		var saved storedAccess
		saved, err = loadStoredAccess(a.work, c.AccessID)
		if err == nil {
			guest, err = decodeAccessKey(saved.Invite)
			if err == nil && (guest.Server.Server != saved.Connection.Server.Server ||
				guest.Server.Port != saved.Connection.Server.Port || guest.Server.Certificate != saved.Connection.Server.Certificate) {
				err = errors.New("гостевой доступ относится к другому серверу")
			}
		}
	}
	if err != nil || !strings.HasPrefix(guest.Server.Password, "friend:") {
		return "", errors.New("сначала настройте общий доступ на своём сервере NetBridge")
	}
	guest.DNSDomains = invitationDomains(c.DNSDomains)
	guest.ProxyDomains = invitationDomains(selfHostedProxyDomains(c))
	return encodeAccessKey(guest)
}

func legacyShareID(ip string) string {
	address, err := publicServerIP(ip)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256([]byte("netbridge-share:" + address))
	return hex.EncodeToString(digest[:16])
}

func loadLegacyShare(work, ip string) (managedAccess, error) {
	saved, err := loadStoredAccess(work, legacyShareID(ip))
	if err == nil && (saved.Connection.Server.Server != ip || !strings.HasPrefix(saved.Connection.Server.Password, "friend:")) {
		err = errors.New("гостевой доступ относится к другому серверу")
	}
	return saved.Connection, err
}

func (a *controller) legacyShare(ip string) (managedAccess, error) {
	return loadLegacyShare(a.work, ip)
}

func (a *controller) inspectSelfHost(request selfHostRequest, sharing bool) (uint64, error) {
	return a.runProfileSetup("Получаем отпечаток ключа хоста SSH…", setupModeFor(sharing), func(ctx context.Context, _ config, _, _ string) (setupStatus, *storedAccess, error) {
		fingerprint, err := selfHostFingerprint(ctx, request)
		return setupStatus{Fingerprint: fingerprint}, nil, err
	})
}

func (a *controller) discoverSelfHost(request selfHostRequest, sharing bool) (uint64, error) {
	return a.runProfileSetup("Ищем установленный NetBridge на VPS…", setupModeFor(sharing), func(ctx context.Context, _ config, _, _ string) (setupStatus, *storedAccess, error) {
		response, err := runSelfHostCommand(ctx, request, "discover", "")
		if err != nil {
			return setupStatus{}, nil, err
		}
		installation, err := readSelfHostInstallation(request, response)
		return setupStatus{Installation: &installation}, nil, err
	})
}

func (a *controller) connectSelfHost(request selfHostRequest, installation selfHostInstallation, action string, sharing bool) (uint64, error) {
	return a.connectSelfHostNamed(request, installation, action, sharing, "")
}

func (a *controller) connectSelfHostNamed(request selfHostRequest, installation selfHostInstallation, action string, sharing bool, profileName string) (uint64, error) {
	if sharing && (action == "reinstall" || (action == "attach" && installation.Kind != "managed")) {
		return 0, errors.New("выберите установку для общего доступа")
	}
	var message string
	switch action {
	case "attach":
		if installation.Kind == "legacy" {
			return a.runSetup("Проверяем сохранённый профиль VPS…", func(_ context.Context, c config, _, _ string) (setupStatus, *storedAccess, error) {
				a.mu.Lock()
				effective := a.effectiveConfig(c)
				a.mu.Unlock()
				if effective.AccessID != "" || effective.DoHIP != installation.IP || effective.DoH == "" || effective.HTTPSProxy == "" {
					return setupStatus{}, nil, errors.New("для этой прежней установки нужен настроенный профиль NetBridge на этом ПК. Для гостевого ключа установите Self-Hosted на свободном порту")
				}
				effective.SetupRequired = false
				return setupStatus{Message: "Сохранённый профиль VPS подключён.", resumeLegacy: true}, nil, effective.validate()
			})
		}
		message = "Загружаем настройки установленного сервера…"
	case "reinstall":
		if !isReinstallConfirmation(request.Confirm) {
			return 0, errors.New("введите ПЕРЕУСТАНОВИТЬ или REINSTALL для подтверждения")
		}
		message = "Переустанавливаем службы NetBridge и проверяем доступ…"
	case "install":
		message = "Развёртываем сервер и проверяем доступ…"
	default:
		return 0, errors.New("неизвестное действие Self-Hosted")
	}
	if action != "install" {
		if installation.Kind != "managed" || request.IP != installation.IP {
			return 0, errors.New("повторите проверку установки NetBridge")
		}
		request.RelayPort = installation.Port
	}
	return a.runProfileSetup(message, setupModeFor(sharing), func(ctx context.Context, c config, _, toolsDir string) (setupStatus, *storedAccess, error) {
		if sharing && (c.AccessID != "" || c.SetupRequired || c.DoHIP != request.IP || legacyShareID(c.DoHIP) == "") {
			return setupStatus{}, nil, errors.New("для общего доступа укажите адрес текущего сервера NetBridge")
		}
		response, err := runSelfHostCommand(ctx, request, action, installation.CertificateSHA256)
		if err != nil {
			return setupStatus{}, nil, err
		}
		profiles, err := readSelfHostProfiles(request, response)
		if err != nil {
			return setupStatus{}, nil, err
		}
		var result setupStatus
		if profiles.ManualFirewall {
			result.manualFirewallPort = request.RelayPort
		}
		access := managedAccess{
			Server: profiles.Owner, DNSDomains: c.DNSDomains, ProxyDomains: selfHostedProxyDomains(c),
		}
		friend := managedAccess{
			Server: profiles.Friend, DNSDomains: invitationDomains(c.DNSDomains), ProxyDomains: invitationDomains(selfHostedProxyDomains(c)),
		}
		probeErr := testSelfHostAccessWithTools(ctx, c, friend, toolsDir)
		if probeErr != nil && sharing {
			return result, nil, fmt.Errorf("проверка гостевого ключа: %w", probeErr)
		}
		if sharing {
			result.Message = "Общий доступ настроен."
			result.shareOnly = true
			return result, &storedAccess{Connection: friend}, nil
		}
		invite, err := encodeAccessKey(friend)
		if err != nil {
			return setupStatus{}, nil, err
		}
		result.Message = "Подключение настроено."
		if probeErr != nil {
			result.unverified = true
			result.Message = "Профиль сохранён, но VPS недоступен. Проверьте UDP-порт и повторите подключение."
		}
		result.profileName = strings.TrimSpace(profileName)
		return result, &storedAccess{Connection: access, Invite: invite}, nil
	})
}

func (a *controller) removeSelfHost(request selfHostRequest) (uint64, error) {
	if !isRemoveConfirmation(request.Confirm) {
		return 0, errors.New("введите УДАЛИТЬ или DELETE для подтверждения")
	}
	return a.runSetup("Удаляем службы NetBridge с VPS…", func(ctx context.Context, c config, workDir, _ string) (setupStatus, *storedAccess, error) {
		saved, err := loadManagedOwner(workDir, c.AccessID)
		if err != nil || saved.Invite == "" {
			return setupStatus{}, nil, errors.New("управление сервером доступно владельцу Self-Hosted")
		}
		server := saved.Connection.Server
		if request.IP != server.Server || request.RelayPort != server.Port {
			return setupStatus{}, nil, errors.New("адрес операции отличается от сохранённого сервера")
		}
		digest := sha256.Sum256([]byte(server.Certificate))
		response, err := runSelfHostCommand(ctx, request, "remove", hex.EncodeToString(digest[:]))
		if err != nil {
			return setupStatus{}, nil, err
		}
		var result struct{ Removed bool }
		if json.Unmarshal(response, &result) != nil || !result.Removed {
			return setupStatus{}, nil, errors.New("VPS не подтвердил удаление установки")
		}
		return setupStatus{Message: "Службы NetBridge удалены с VPS.", eraseLocal: true}, nil, nil
	})
}

func parseGuestSummary(response []byte) (string, error) {
	var body struct {
		Guests []struct {
			Name    string `json:"guest"`
			Expires string `json:"expiresAt"`
		} `json:"guests"`
	}
	invalid := errors.New("сервер вернул неверный список гостей")
	if json.Unmarshal(extractFramedJSON(response), &body) != nil || body.Guests == nil || len(body.Guests) > 64 {
		return "", invalid
	}
	var lines []string
	for _, entry := range body.Guests {
		if !guestNamePattern.MatchString(entry.Name) {
			return "", invalid
		}
		end := "∞"
		if entry.Expires != "" {
			t, err := time.Parse(time.RFC3339, entry.Expires)
			if err != nil {
				return "", invalid
			}
			end = t.UTC().Format("2006-01-02 15:04 UTC")
		}
		lines = append(lines, entry.Name+"   ·   "+end)
	}
	if len(lines) == 0 {
		return "—", nil
	}
	return strings.Join(lines, "\n"), nil
}

func (a *controller) revokeSelfHostFriend(request selfHostRequest) (uint64, error) {
	return a.runProfileSetup("Управление гостевым доступом…", setupKeepSession, func(ctx context.Context, c config, workDir, toolsDir string) (setupStatus, *storedAccess, error) {
		if c.AccessID == "" {
			return setupStatus{}, nil, errors.New("отзыв гостевого ключа доступен владельцу Self-Hosted")
		}
		saved, err := loadStoredAccess(workDir, c.AccessID)
		if err != nil || saved.Invite == "" {
			return setupStatus{}, nil, errors.New("отзыв гостевого ключа доступен владельцу Self-Hosted")
		}
		server := saved.Connection.Server
		if request.IP != server.Server || request.RelayPort != server.Port {
			return setupStatus{}, nil, errors.New("адрес операции отличается от сохранённого сервера")
		}
		digest := sha256.Sum256([]byte(server.Certificate))
		action := "revoke"
		if request.GuestAction != "" {
			if request.GuestAction != "list-guests" && request.GuestAction != "prune-expired" && ((request.GuestAction != "issue" && request.GuestAction != "drop") || !guestNamePattern.MatchString(request.Guest)) {
				return setupStatus{}, nil, errors.New("некорректное имя гостя")
			}
			action = request.GuestAction
		}
		response, err := runSelfHostCommand(ctx, request, action, hex.EncodeToString(digest[:]))
		if err != nil {
			return setupStatus{}, nil, err
		}
		if action == "list-guests" {
			summary, e := parseGuestSummary(response)
			return setupStatus{shareOnly: true, personal: true, Complete: true, guestSummary: summary}, nil, e
		}
		if action == "prune-expired" {
			var reply struct {
				Pruned []string `json:"pruned"`
			}
			if json.Unmarshal(extractFramedJSON(response), &reply) != nil || reply.Pruned == nil {
				return setupStatus{}, nil, errors.New("VPS не подтвердил очистку")
			}
			msg := "Просроченных ключей нет."
			if len(reply.Pruned) > 0 {
				msg = "Просроченные ключи отозваны."
			}
			return setupStatus{Message: msg, shareOnly: true, personal: true, Complete: true}, nil, nil
		}
		profiles, err := readSelfHostProfiles(request, response)
		if err != nil {
			return setupStatus{}, nil, err
		}
		if action == "drop" {
			return setupStatus{Message: "Персональный доступ отозван.", shareOnly: true, personal: true, Complete: true}, nil, nil
		}
		friend := managedAccess{
			Server: profiles.Friend, DNSDomains: invitationDomains(c.DNSDomains), ProxyDomains: invitationDomains(selfHostedProxyDomains(c)),
		}
		if action == "issue" {
			friend.ExpiresAt = profiles.ExpiresAt
			friend.MaxUpMbps = request.GuestMaxUpMbps
			friend.MaxDownMbps = request.GuestMaxDownMbps
		}
		invite, err := encodeAccessKey(friend)
		if err != nil {
			return setupStatus{}, nil, err
		}
		if action == "issue" {
			return setupStatus{Message: "Персональный ключ создан. Сохраните его сейчас.", shareOnly: true, personal: true, personalKey: invite, Complete: true}, nil, nil
		}
		updated := saved
		updated.Invite = invite
		// Persist the rotated guest key immediately once the VPS confirmed rotation
		// so a transient probe error never leaves the revoked invite in DPAPI storage.
		a.mu.Lock()
		writeErr := writeStoredAccess(workDir, c.AccessID, updated)
		a.mu.Unlock()
		if writeErr != nil {
			return setupStatus{}, nil, fmt.Errorf("ключ отозван на VPS, но не сохранён локально: %w", writeErr)
		}
		msg := "Прежний гостевой ключ отозван, создан новый."
		probeErr := testSelfHostAccessWithTools(ctx, c, friend, toolsDir)
		if probeErr != nil {
			msg = fmt.Sprintf("Прежний гостевой ключ отозван и новый сохранён, но проверка не удалась: %v", probeErr)
		}
		return setupStatus{Message: msg, shareOnly: true, rotateInvite: true, alreadyPersisted: true, unverified: probeErr != nil}, &updated, nil
	})
}

func (a *controller) rotateSelfHostCert(request selfHostRequest) (uint64, error) {
	return a.runProfileSetup("Обновляем TLS-сертификат на VPS…", setupStopSession, func(ctx context.Context, c config, workDir, toolsDir string) (setupStatus, *storedAccess, error) {
		if c.AccessID == "" {
			return setupStatus{}, nil, errors.New("обновление сертификата доступно владельцу Self-Hosted")
		}
		saved, err := loadManagedOwner(workDir, c.AccessID)
		if err != nil || saved.Invite == "" {
			return setupStatus{}, nil, errors.New("обновление сертификата доступно владельцу Self-Hosted")
		}
		server := saved.Connection.Server
		if request.IP != server.Server || request.RelayPort != server.Port {
			return setupStatus{}, nil, errors.New("адрес операции отличается от сохранённого сервера")
		}
		digest := sha256.Sum256([]byte(server.Certificate))
		response, err := runSelfHostCommand(ctx, request, "rotate-cert", hex.EncodeToString(digest[:]))
		if err != nil {
			return setupStatus{}, nil, err
		}
		profiles, err := readSelfHostProfiles(request, response)
		if err != nil {
			return setupStatus{}, nil, err
		}
		ownerAccess := managedAccess{
			Server: profiles.Owner, DNSDomains: c.DNSDomains, ProxyDomains: c.ProxyDomains,
		}
		friendAccess := managedAccess{
			Server: profiles.Friend, DNSDomains: invitationDomains(c.DNSDomains), ProxyDomains: invitationDomains(selfHostedProxyDomains(c)),
		}
		invite, err := encodeAccessKey(friendAccess)
		if err != nil {
			return setupStatus{}, nil, err
		}
		updated := storedAccess{Connection: ownerAccess, Invite: invite, Preferences: saved.Preferences}
		a.mu.Lock()
		writeErr := writeStoredAccess(workDir, c.AccessID, updated)
		a.mu.Unlock()
		if writeErr != nil {
			return setupStatus{}, nil, fmt.Errorf("сертификат обновлён на VPS, но не сохранён локально: %w", writeErr)
		}
		msg := "TLS-сертификат обновлён. Раздайте гостям новый ключ доступа."
		probeErr := testSelfHostAccessWithTools(ctx, c, friendAccess, toolsDir)
		if probeErr != nil {
			msg = fmt.Sprintf("TLS-сертификат обновлён и сохранён, но проверка не удалась: %v", probeErr)
		}
		return setupStatus{Message: msg, rotateCert: true, alreadyPersisted: true, unverified: probeErr != nil}, &updated, nil
	})
}

func (a *controller) importAccessKeyNamed(name, key string) (uint64, error) {
	return a.importInvitation(name, key, false)
}

func (a *controller) importInvitation(name, key string, connectionOnly bool) (uint64, error) {
	access, err := decodeAccessKey(key)
	if err != nil {
		return 0, err
	}
	if connectionOnly {
		access.DNSDomains, access.ProxyDomains = "", ""
	}
	if _, err := reviewInvitation(access); err != nil {
		return 0, err
	}
	cleanName := normalizeProfileName(name, "")
	return a.runProfileSetup("Проверяем ключ и доступ к серверу…", setupKeepSession, func(ctx context.Context, c config, _, toolsDir string) (setupStatus, *storedAccess, error) {
		if err := testSelfHostAccessWithTools(ctx, c, access, toolsDir); err != nil {
			return setupStatus{}, nil, err
		}
		return setupStatus{Message: "Ключ подключён.", importedKey: true, profileName: cleanName}, &storedAccess{Connection: access}, nil
	})
}

func (a *controller) runSetup(message string, run func(context.Context, config, string, string) (setupStatus, *storedAccess, error)) (uint64, error) {
	return a.runProfileSetup(message, setupWhileIdle, run)
}

type setupMode int

const (
	setupWhileIdle setupMode = iota
	setupKeepSession
	setupStopSession
)

func setupModeFor(sharing bool) setupMode {
	if sharing {
		return setupKeepSession
	}
	return setupWhileIdle
}

func (a *controller) runProfileSetup(message string, mode setupMode, run func(context.Context, config, string, string) (setupStatus, *storedAccess, error)) (uint64, error) {
	return a.runProfileSetupInternal(message, mode, "", run)
}

func (a *controller) runProfileSetupInternal(message string, mode setupMode, deleteTargetID string, run func(context.Context, config, string, string) (setupStatus, *storedAccess, error)) (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ctx.Err(); err != nil {
		return 0, err
	}
	if deleteTargetID != "" {
		if a.config.AccessID == deleteTargetID {
			mode = setupStopSession
		} else {
			mode = setupKeepSession
		}
	}
	if (a.run != nil && mode == setupWhileIdle) || a.taskDone != nil {
		return 0, errors.New("отключите NetBridge и дождитесь завершения текущей операции")
	}
	c := a.config
	c.Profiles = append([]keyProfileMeta(nil), c.Profiles...)
	workDir := a.work
	toolsDir := a.tools
	done := make(chan struct{})
	a.taskDone = done
	a.state.Task = "setup"
	id := a.state.Setup.ID + 1
	a.state.Setup = setupStatus{ID: id, Message: message}
	var service *session
	if mode == setupStopSession && a.run != nil {
		service = a.run
		a.reconnect = false
		a.state.Phase = "stopping"
		service.cancel()
	}
	a.notifyLocked()
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(a.ctx, 5*time.Minute)
		defer cancel()
		var result setupStatus
		var access *storedAccess
		var err error
		if service != nil {
			<-service.done
			err = service.err
		}
		if err == nil {
			result, access, err = run(ctx, c, workDir, toolsDir)
		}
		var workerToClose *tunWorker
		toolsReady := installed(toolsDir, singBox) && installed(toolsDir, wintun)
		a.mu.Lock()
		if err == nil && a.ctx.Err() == nil && (access != nil || result.eraseLocal || result.deleteProfileID != "" || result.resumeLegacy) {
			switch {
			case result.deleteProfileID != "":
				workerToClose, err = a.deleteProfileLocked(result.deleteProfileID)
			case result.eraseLocal:
				workerToClose, err = a.eraseAccessLocked()
			case result.resumeLegacy:
				var profile config
				profile, err = loadConfig(a.profile)
				if err == nil {
					profile.Transport, profile.DNSEnabled, profile.SetupRequired = "global", true, false
					err = a.writeProfile(profile)
				}
			case result.rotateInvite:
				if !result.alreadyPersisted {
					err = writeStoredAccess(a.work, c.AccessID, *access)
				}
			case result.rotateCert:
				if !result.alreadyPersisted {
					err = writeStoredAccess(a.work, c.AccessID, *access)
				}
				if err == nil {
					a.config = a.effectiveConfig(a.config)
				}
			case result.shareOnly:
				err = writeStoredAccess(a.work, legacyShareID(c.DoHIP), *access)
			default:
				keepActive := result.keepActive || a.run != nil
				result.keepActive = keepActive
				if keepActive && result.importedKey {
					if result.profileName != "" {
						result.Message = fmt.Sprintf("Ключ «%s» добавлен.", result.profileName)
					} else {
						result.Message = "Ключ добавлен."
					}
				}
				err = a.storeAccessWithName(a.config, *access, result.profileName, keepActive)
			}
			if err == nil {
				result.Complete = true
				if !result.shareOnly && !result.keepActive && result.deleteProfileID == "" {
					a.state.Message = result.Message
					a.state.MessageKind = msgKindSuccess
					a.state.Phase = "idle"
					a.state.Issue = result.unverified
					if result.unverified {
						a.state.MessageKind = msgKindWarning
					}
				} else if result.keepActive || result.deleteProfileID != "" {
					a.state.Message = result.Message
					a.state.MessageKind = msgKindSuccess
					a.state.NoticeSeq++
				}
			}
		}
		if err != nil {
			result.Error = err.Error()
		}
		result.ID = id
		a.state.Setup = result
		a.taskDone = nil
		a.state.Task = ""
		a.toolsTUN = toolsReady
		a.notifyLocked()
		a.mu.Unlock()
		if workerToClose != nil {
			workerToClose.close()
		}
	}()
	return id, nil
}

func newAccessID() string {
	var random [16]byte
	rand.Read(random[:])
	return hex.EncodeToString(random[:])
}

func (a *controller) storeAccess(c config, access storedAccess) error {
	return a.storeAccessWithName(c, access, "", false)
}

// Archive the outgoing key's last saved rules in its existing DPAPI record.
// The active client.json remains authoritative until the switch commits.
func (a *controller) archiveKeySettings(c config) error {
	if c.AccessID == "" || c.SetupRequired {
		return nil
	}
	saved, err := loadStoredAccess(a.work, c.AccessID)
	if err != nil {
		// An unreadable key cannot be activated. Allow recovery by re-import.
		// Leave its protected record untouched.
		return nil
	}
	prefs := keyPreferences{UDPEnabled: c.UDPEnabled, HTTP3Enabled: c.HTTP3Enabled, BackupAccessID: c.BackupAccessID, RouteProcesses: c.RouteProcesses, RouteCIDRs: c.RouteCIDRs}
	if saved.Connection.DNSDomains == c.DNSDomains && saved.Connection.ProxyDomains == c.ProxyDomains &&
		reflect.DeepEqual(saved.Preferences, &prefs) {
		return nil
	}
	saved.Connection.DNSDomains, saved.Connection.ProxyDomains = c.DNSDomains, c.ProxyDomains
	saved.Preferences = &prefs
	if err := saved.Connection.validate(); err != nil {
		return err
	}
	return writeStoredAccess(a.work, c.AccessID, saved)
}

func configWithSavedKey(c config, id string, saved storedAccess) config {
	c = configWithAccess(c, saved.Connection)
	c.AccessID = id
	c.RouteProcesses, c.RouteCIDRs = nil, nil
	if saved.Preferences != nil {
		c.UDPEnabled = saved.Preferences.UDPEnabled
		c.HTTP3Enabled = saved.Preferences.HTTP3Enabled
		c.RouteProcesses, c.RouteCIDRs = saved.Preferences.RouteProcesses, saved.Preferences.RouteCIDRs
		if b := saved.Preferences.BackupAccessID; b != "" && b != id && c.findProfile(b) != nil {
			c.BackupAccessID = b
		}
	}
	return c
}

func (a *controller) storeAccessWithName(c config, access storedAccess, profileName string, keepActive bool) error {
	id := newAccessID()
	if !keepActive {
		if err := a.captureTrafficLocked(time.Now()); err != nil {
			return err
		}
	}
	diskCfg, err := loadConfig(a.profile)
	if err != nil {
		return err
	}
	if len(diskCfg.Profiles) == 0 && len(c.Profiles) > 0 {
		diskCfg.Profiles = append([]keyProfileMeta(nil), c.Profiles...)
	}
	// Preserve existing active key in the Profiles list if migrating from single-key config.
	if diskCfg.AccessID != "" && diskCfg.findProfile(diskCfg.AccessID) == nil {
		if prevSaved, prevErr := loadStoredAccess(a.work, diskCfg.AccessID); prevErr == nil {
			srv := prevSaved.Connection.Server
			diskCfg.upsertProfile(keyProfileMeta{
				ID:     diskCfg.AccessID,
				Name:   net.JoinHostPort(srv.Server, fmt.Sprintf("%d", srv.Port)),
				Server: srv.Server,
				Port:   srv.Port,
			})
		}
	}

	srv := access.Connection.Server
	fallbackName := net.JoinHostPort(srv.Server, fmt.Sprintf("%d", srv.Port))
	isOwner := access.Invite != ""
	meta := keyProfileMeta{
		ID:      id,
		Name:    normalizeProfileName(profileName, fallbackName),
		Server:  srv.Server,
		Port:    srv.Port,
		AddedAt: time.Now().UTC().Format(time.RFC3339),
		IsOwner: &isOwner,
	}

	candidate := configWithSavedKey(diskCfg, id, access)
	candidate.upsertProfile(meta)
	if err := candidate.validate(); err != nil {
		return err
	}
	if !keepActive {
		if err := a.archiveKeySettings(diskCfg); err != nil {
			return err
		}
	}
	if err := writeStoredAccess(a.work, id, access); err != nil {
		return fmt.Errorf("не удалось защитить ключ NetBridge: %w", err)
	}

	next := candidate
	if keepActive {
		next = diskCfg
		next.upsertProfile(meta)
		next.SetupRequired = false
	}
	if err := saveConfig(a.profile, next); err != nil {
		_ = os.Remove(filepath.Join(a.work, "keys", id+".dpapi"))
		return fmt.Errorf("не удалось сохранить профиль: %w", err)
	}
	if keepActive {
		// Resolve credentials only after persisting the public profile.
		next = a.effectiveConfig(next)
	}
	a.config = next
	return nil
}

func (a *controller) switchProfile(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ctx.Err(); err != nil {
		return err
	}
	if a.taskDone != nil || (a.run != nil && a.state.Phase != "ready") {
		return errors.New("дождитесь завершения текущей операции")
	}
	if !accessIDPattern.MatchString(id) {
		return errors.New("неверный идентификатор ключа NetBridge")
	}
	if a.config.AccessID == id {
		return nil
	}
	saved, err := loadStoredAccess(a.work, id)
	repair := a.run == nil && errors.Is(err, errCertificateExpired) && expiredOwner(saved)
	if repair {
		err = nil
	}
	if err != nil {
		return err
	}
	if err := a.captureTrafficLocked(time.Now()); err != nil {
		return err
	}
	diskCfg, err := loadConfig(a.profile)
	if err != nil {
		return err
	}
	if len(diskCfg.Profiles) == 0 && len(a.config.Profiles) > 0 {
		diskCfg.Profiles = append([]keyProfileMeta(nil), a.config.Profiles...)
	}
	next := configWithSavedKey(diskCfg, id, saved)
	srv := saved.Connection.Server
	if next.findProfile(id) == nil {
		next.upsertProfile(keyProfileMeta{
			ID:     id,
			Name:   net.JoinHostPort(srv.Server, fmt.Sprintf("%d", srv.Port)),
			Server: srv.Server,
			Port:   srv.Port,
		})
	}
	if err := next.validate(); err != nil && !(repair && errors.Is(err, errCertificateExpired)) {
		return err
	}
	if err := a.archiveKeySettings(diskCfg); err != nil {
		return err
	}
	if err := saveConfig(a.profile, next); err != nil {
		return fmt.Errorf("не удалось сохранить профиль: %w", err)
	}
	a.config = next
	profileName := id
	if meta := next.findProfile(id); meta != nil && meta.Name != "" {
		profileName = meta.Name
	}

	service := a.run
	if service == nil {
		a.state.Message = fmt.Sprintf("Выбран ключ «%s».", profileName)
		a.state.MessageKind = msgKindSuccess
		a.state.Issue = false
		a.state.NoticeSeq++
		a.notifyLocked()
		return nil
	}

	done := make(chan struct{})
	a.taskDone = done
	a.reconnect = true
	a.state.Task = "apply"
	a.state.Phase = "stopping"
	a.state.Issue = false
	a.state.MessageKind = msgKindInfo
	a.state.Message = fmt.Sprintf("Переключаемся на «%s»…", profileName)
	a.notifyLocked()
	service.cancel()
	go func() {
		defer close(done)
		<-service.done
		a.mu.Lock()
		defer a.mu.Unlock()
		if service.err != nil {
			a.state.Phase = "error"
			a.state.Issue = true
			a.state.MessageKind = msgKindError
			a.state.Message = service.err.Error()
		} else if a.reconnect && a.ctx.Err() == nil {
			if launchErr := a.launchLocked(); launchErr != nil {
				a.state.Phase = "error"
				a.state.Issue = true
				a.state.MessageKind = msgKindError
				a.state.Message = launchErr.Error()
			}
		} else if a.state.Phase == "stopping" {
			a.state.Phase = "idle"
			a.state.MessageKind = msgKindInfo
			a.state.Message = fmt.Sprintf("Выбран ключ «%s».", profileName)
		}
		a.reconnect = false
		a.taskDone = nil
		a.state.Task = ""
		a.notifyLocked()
	}()
	return nil
}

func (a *controller) deleteProfile(id string) (uint64, error) {
	if !accessIDPattern.MatchString(id) {
		return 0, errors.New("неверный идентификатор ключа NetBridge")
	}
	a.mu.Lock()
	name := ""
	if meta := a.config.findProfile(id); meta != nil {
		name = meta.Name
	}
	a.mu.Unlock()
	msg := "Удаляем ключ…"
	doneMsg := "Ключ удалён."
	if name != "" {
		doneMsg = fmt.Sprintf("Ключ «%s» удалён.", name)
	}
	return a.runProfileSetupInternal(msg, setupKeepSession, id, func(_ context.Context, _ config, _, _ string) (setupStatus, *storedAccess, error) {
		return setupStatus{Message: doneMsg, deleteProfileID: id}, nil, nil
	})
}

func (a *controller) deleteProfileLocked(id string) (*tunWorker, error) {
	if id == a.config.AccessID {
		if a.run != nil {
			return nil, errors.New("отключите NetBridge и дождитесь завершения текущей операции")
		}
		if err := a.captureTrafficLocked(time.Now()); err != nil {
			return nil, err
		}
	}
	previous, err := loadConfig(a.profile)
	if err != nil {
		return nil, err
	}
	c := previous
	if len(c.Profiles) == 0 && len(a.config.Profiles) > 0 {
		c.Profiles = append([]keyProfileMeta(nil), a.config.Profiles...)
	}
	remaining := make([]keyProfileMeta, 0, len(c.Profiles))
	for _, meta := range c.Profiles {
		if meta.ID != id {
			remaining = append(remaining, meta)
		}
	}
	c.Profiles = remaining
	if c.BackupAccessID == id {
		c.BackupAccessID = ""
	}

	deletingActive := c.AccessID == id
	closeWorker := false
	if deletingActive {
		switched := false
		for _, candidate := range remaining {
			if saved, loadErr := loadStoredAccess(a.work, candidate.ID); loadErr == nil {
				c = configWithSavedKey(c, candidate.ID, saved)
				c.Profiles = remaining
				if c.BackupAccessID == id || c.BackupAccessID == candidate.ID {
					c.BackupAccessID = ""
				}
				switched = true
				break
			}
		}
		if !switched {
			c.Transport, c.DNSEnabled = "global", true
			c.AccessID, c.Access = "", nil
			c.SetupRequired = true
			closeWorker = true
		}
	}
	if err := saveConfig(a.profile, c); err != nil {
		return nil, err
	}
	if err := a.removeOldAccess(id); err != nil {
		if rollback := saveConfig(a.profile, previous); rollback == nil {
			return nil, err
		} else {
			a.config = a.effectiveConfig(c)
			return nil, errors.Join(err, rollback)
		}
	}
	var workerToClose *tunWorker
	if closeWorker && a.worker != nil {
		workerToClose = a.worker
		a.worker = nil
	}
	a.config = a.effectiveConfig(c)
	return workerToClose, nil
}

func (a *controller) forgetConnection() (uint64, error) {
	return a.runProfileSetup("Отключаем и сбрасываем локальное подключение…", setupStopSession,
		func(_ context.Context, _ config, _, _ string) (setupStatus, *storedAccess, error) {
			return setupStatus{Message: "Сервер удалён из приложения.", eraseLocal: true}, nil, nil
		})
}

func (a *controller) eraseAccessLocked() (*tunWorker, error) {
	previous, err := loadConfig(a.profile)
	if err != nil {
		return nil, err
	}
	if previous.AccessID != "" {
		return a.deleteProfileLocked(previous.AccessID)
	}
	c, id := previous, legacyShareID(previous.DoHIP)
	c.Transport, c.DNSEnabled = "global", true
	c.AccessID, c.Access = "", nil
	c.HTTPSProxy = ""
	if u, err := url.Parse(c.DoH); err != nil || u.User != nil || u.Path != "/dns-query" || u.RawQuery != "" || u.Fragment != "" {
		c.DoH, c.DoHIP = "", ""
	}
	for _, meta := range previous.Profiles {
		if saved, e := loadStoredAccess(a.work, meta.ID); e == nil {
			c = configWithSavedKey(c, meta.ID, saved)
			break
		}
	}
	c.SetupRequired = c.AccessID == ""
	if err := saveConfig(a.profile, c); err != nil {
		return nil, err
	}
	if err := a.removeOldAccess(id); err != nil {
		if rollback := saveConfig(a.profile, previous); rollback == nil {
			return nil, err
		} else {
			a.config = c
			return nil, errors.Join(err, rollback)
		}
	}
	workerToClose := a.worker
	a.worker = nil
	a.config = c
	return workerToClose, nil
}

func (a *controller) removeOldAccess(id string) error {
	if !accessIDPattern.MatchString(id) {
		return nil
	}
	err := os.Remove(filepath.Join(a.work, "keys", id+".dpapi"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func configWithAccess(c config, access managedAccess) config {
	c.Transport = "global"
	c.DNSEnabled = true
	c.UDPEnabled = true
	c.SetupRequired = false
	c.HTTPSProxy, c.DoH, c.DoHIP = "", "", ""
	c.HTTP3Enabled = false
	c.BackupAccessID, c.BackupAccess = "", nil
	c.DNSDomains, c.ProxyDomains = access.DNSDomains, access.ProxyDomains
	c.UDP, c.DiscordUDP, c.Access = nil, nil, &access
	return c
}

func testSelfHostAccessWithTools(ctx context.Context, c config, access managedAccess, toolsDir string) error {
	if err := access.validate(); err != nil {
		return err
	}
	for _, tool := range []component{singBox, wintun} {
		if err := installComponent(ctx, toolsDir, tool); err != nil {
			return fmt.Errorf("%s: %w", tool.file, err)
		}
	}
	return probeSelfHost(ctx, configWithAccess(c, access), toolsDir)
}

func probeSelfHost(ctx context.Context, c config, toolsDirectory string) error {
	// Stage verified binaries into an isolated temporary runtime directory so
	// planted DLLs or TOCTOU swaps in the user-writable tools directory cannot
	// hijack sing-box execution (consistent with runTunSession's threat model).
	probeDir, err := newProbeDirectory()
	if err != nil {
		return err
	}
	defer os.RemoveAll(probeDir)
	enforceAdmin := windows.GetCurrentProcessToken().IsElevated()
	if err := stageVerifiedBinariesWithACL(toolsDirectory, probeDir, []verifiedBinary{
		{name: singBox.file, destName: singBoxRuntimeFile, digest: singBoxDigest},
		{name: singBox.sidecar, digest: cronetDigest},
	}, enforceAdmin); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	c.HTTPPort = listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	c.localSecret = newAccessID()
	settings, err := c.tunnelConfig(c.HTTPPort, false)
	if err != nil {
		return err
	}
	env, err := sanitizedSystemEnv()
	if err != nil {
		clear(settings)
		return err
	}
	cmd := exec.CommandContext(ctx, filepath.Join(probeDir, singBoxRuntimeFile), "run", "-c", "stdin", "--disable-color")
	cmd.Dir = probeDir
	cmd.Env = env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		clear(settings)
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	job, err := startManagedProcess(cmd, enforceAdmin)
	if err != nil {
		_ = stdin.Close()
		clear(settings)
		return err
	}
	defer windows.CloseHandle(job)
	go func(buf []byte) {
		_, _ = stdin.Write(buf)
		clear(buf)
		_ = stdin.Close()
	}(settings)
	exits := make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		waitErr := cmd.Wait()
		if waitErr == nil {
			waitErr = errors.New("sing-box завершился до завершения проверки")
		}
		exits <- waitErr
		close(exited)
	}()
	defer func() {
		cancel()
		_ = windows.TerminateJobObject(job, 1)
		<-exited
	}()
	if err := waitPort(ctx, c.HTTPPort, exits); err != nil {
		return fmt.Errorf("не удалось запустить локальную проверку: %w", err)
	}
	if err := verifyProxy(ctx, c); err != nil {
		return fmt.Errorf("проверьте доступность UDP/%d до VPS и ключ: %w", c.Access.Server.Port, err)
	}
	return nil
}

func expiredOwner(saved storedAccess) bool {
	return saved.Invite != "" && strings.HasPrefix(saved.Connection.Server.Password, "owner:")
}

// Expired identity can authorize an SSH-verified repair, never data-plane use.
func loadManagedOwner(work, id string) (storedAccess, error) {
	saved, err := loadStoredAccess(work, id)
	if errors.Is(err, errCertificateExpired) && expiredOwner(saved) {
		return saved, nil
	}
	return saved, err
}
