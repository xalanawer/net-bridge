// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

var validSSHHostPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)

//go:embed server/publish.py
var remoteDomainSyncScript string

func resolveOpenSSHExecutable() (string, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	sshPath := filepath.Join(system, "OpenSSH", "ssh.exe")
	if ok, statErr := isRegularNonReparse(sshPath); statErr == nil && ok {
		return sshPath, nil
	}
	return "", errors.New("не найден системный клиент Windows OpenSSH (System32\\OpenSSH\\ssh.exe)")
}

func buildFullVPSPolicyPayload(c config) ([]byte, string, error) {
	ip, ipErr := netip.ParseAddr(strings.TrimSpace(c.DoHIP))
	if c.AccessID != "" || c.SetupRequired || ipErr != nil || !isPublicUnicastIP(ip) {
		return nil, "", errors.New("публикация доступна только для настроенного профиля Full VPS")
	}
	dnsExact, dnsSuffix, err := parseDomainRules(c.DNSDomains)
	if err != nil {
		return nil, "", fmt.Errorf("список DNS: %w", err)
	}
	proxyDomains := []string{}
	telegramV4 := []string{}
	if c.UDPEnabled {
		proxyDomains, err = domainRules(c.ProxyDomains)
		if err != nil {
			return nil, "", fmt.Errorf("список Proxy: %w", err)
		}
		if hasTelegramDomainExactSuffix(dnsExact, append(slices.Clone(dnsSuffix), proxyDomains...)) {
			telegramV4, _ = telegramSplitCIDRs()
		}
	}
	payloadJSON, err := json.Marshal(map[string]any{
		"endpoint":      ip.String(),
		"exact":         dnsExact,
		"suffix":        dnsSuffix,
		"proxy":         proxyDomains,
		"telegramCidrs": telegramV4,
		"publishUdp":    c.UDPEnabled,
	})
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(payloadJSON)
	return payloadJSON, hex.EncodeToString(sum[:]), nil
}

func (c config) fullVPSPolicyHash() string {
	_, hash, err := buildFullVPSPolicyPayload(c)
	if err != nil {
		return ""
	}
	return hash
}

func runPublishSSH(ctx context.Context, sshExe, sshHost, operation string, payloadJSON []byte) (string, error) {
	script := strings.Replace(remoteDomainSyncScript, "__PUBLISH_OPERATION__", operation, 1)
	script = strings.Replace(script, "__PAYLOAD__", base64.StdEncoding.EncodeToString(payloadJSON), 1)
	cmd := exec.CommandContext(ctx, sshExe,
		"-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=yes",
		"--", sshHost, `if [ "$(id -u)" = 0 ]; then exec python3 -; else exec sudo -n python3 -; fi`)
	cmd.Stdin = strings.NewReader(script)
	var out limitedInstallerOutput
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	job, err := startManagedProcess(cmd, false)
	if err != nil {
		return "", fmt.Errorf("не удалось запустить SSH: %w", err)
	}
	defer windows.CloseHandle(job)
	err = cmd.Wait()
	return strings.TrimSpace(out.String()), err
}

func parseAppliedMarker(output, expectedHash string) (uint64, bool) {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 3 && fields[0] == "NB-APPLIED" && fields[1] == expectedHash {
			ver, err := strconv.ParseUint(fields[2], 10, 64)
			return ver, err == nil && ver > 0
		}
	}
	return 0, false
}

func queryRemotePolicyState(parent context.Context, sshExe, sshHost, endpoint, operation string) (policyHash string, version uint64, ok bool) {
	qCtx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	payload, err := json.Marshal(map[string]any{"endpoint": endpoint, "queryOnly": true})
	if err != nil {
		return "", 0, false
	}
	out, err := runPublishSSH(qCtx, sshExe, sshHost, operation, payload)
	if err != nil {
		return "", 0, false
	}
	for _, line := range strings.Split(out, "\n") {
		raw, found := strings.CutPrefix(strings.TrimSpace(line), "NB-STATE ")
		if !found {
			continue
		}
		var state struct {
			Operation    string `json:"operation"`
			Version      uint64 `json:"version"`
			PolicySHA256 string `json:"policySha256"`
		}
		if json.Unmarshal([]byte(raw), &state) == nil && state.PolicySHA256 != "" && state.Operation == operation && state.Version > 0 {
			return state.PolicySHA256, state.Version, true
		}
	}
	return "", 0, false
}

func publishDomains(ctx context.Context, c config) error {
	_, _, err := publishDomainsWithVersion(ctx, c)
	return err
}

func publishDomainsWithVersion(ctx context.Context, c config) (string, uint64, error) {
	payloadJSON, expectedHash, err := buildFullVPSPolicyPayload(c)
	if err != nil {
		return "", 0, err
	}
	sshHost := strings.TrimSpace(os.Getenv("NB_SSH_HOST"))
	if sshHost == "" {
		sshHost = "proxy"
	}
	if !validSSHHostPattern.MatchString(sshHost) {
		return "", 0, fmt.Errorf("некорректное имя SSH-хоста: %q", sshHost)
	}
	sshExe, err := resolveOpenSSHExecutable()
	if err != nil {
		return "", 0, err
	}

	runCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	operation := newAccessID()
	out, err := runPublishSSH(runCtx, sshExe, sshHost, operation, payloadJSON)
	if err == nil {
		if ver, ok := parseAppliedMarker(out, expectedHash); ok {
			flushWindowsDNS()
			return expectedHash, ver, nil
		}
		return "", 0, errors.New("VPS не подтвердил версию правил")
	}
	// If SSH dropped after server commit (before stdout arrived), reconcile by
	// querying the persistent server policy state once before reporting failure.
	if ctx.Err() == nil {
		if remoteHash, remoteVer, ok := queryRemotePolicyState(ctx, sshExe, sshHost, strings.TrimSpace(c.DoHIP), operation); ok && remoteHash == expectedHash {
			flushWindowsDNS()
			return expectedHash, remoteVer, nil
		}
	}
	if runCtx.Err() != nil {
		return "", 0, fmt.Errorf("публикация через SSH прервана: %w", runCtx.Err())
	}
	detail := sanitizeErrorDetail(out)
	if detail == "" {
		detail = err.Error()
	}
	return "", 0, fmt.Errorf("ошибка публикации через SSH: %s", detail)
}

func publishFromCLI() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	profile := os.Getenv("NB_PROFILE")
	if profile == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return err
		}
		profile = filepath.Join(cache, "NetBridge", "client.json")
		dir := filepath.Dir(exe)
		if !isUntrustedPortableDir(dir) {
			local := filepath.Join(dir, "client.local.json")
			if ok, err := isRegularNonReparse(local); err == nil && ok {
				profile = local
			}
		}
	}
	c, err := loadConfig(profile)
	if err != nil {
		return err
	}
	return publishDomains(context.Background(), c)
}
