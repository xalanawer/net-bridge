// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const unlockerMarker = "AG_UNLOCKER_NRPT_V2"
const unlockerResolver = "127.0.0.53"

func redirectLegacyDNS(ctx context.Context, work string, exact, suffix []string) (func() error, error) {
	snapshot := filepath.Join(work, "legacy-dns.before.json")
	if err := restoreLegacyDNS(ctx, snapshot); err != nil {
		return nil, err
	}
	rules, err := selectedLegacyRules(exact, suffix)
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return func() error { return nil }, nil
	}
	data, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomicSafe(snapshot, data, true); err != nil {
		return nil, err
	}
	// Always return a non-nil restore function once the snapshot is persisted so
	// disconnect retries recovery even if a partial update + immediate rollback timed out.
	restore := func() error {
		return restoreLegacyDNS(context.Background(), snapshot)
	}
	if err := setLegacyResolvers(ctx, rules, unlockerResolver, tunnelResolver); err != nil {
		return restore, errors.Join(err, restore())
	}
	return restore, nil
}

func selectedLegacyRules(exact, suffix []string) ([]string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`, registry.READ)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer key.Close()
	children, err := key.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	var selected []string
	for _, name := range children {
		id, err := windows.GUIDFromString(name)
		if err != nil {
			continue
		}
		entry, err := registry.OpenKey(key, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		marker, _, _ := entry.GetStringValue("Comment")
		resolver, _, _ := entry.GetStringValue("GenericDNSServers")
		hostnames, _, _ := entry.GetStringsValue("Name")
		entry.Close()
		if marker == unlockerMarker && resolver == unlockerResolver && len(hostnames) == 1 {
			host := strings.TrimPrefix(strings.ToLower(hostnames[0]), ".")
			if slices.Contains(exact, host) || matchesDomain(host, suffix) {
				selected = append(selected, id.String())
			}
		}
	}
	return selected, nil
}

func quarantineSnapshot(path string) error {
	return safeQuarantineSnapshot(path)
}

func restoreLegacyDNS(ctx context.Context, snapshot string) error {
	requireAdmin := windows.GetCurrentProcessToken().IsElevated()
	data, err := readAdminRegularFileSafe(snapshot, 1<<20, requireAdmin)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if errors.Is(err, errInvalidSnapshotFile) {
		return quarantineSnapshot(snapshot)
	}
	if err != nil {
		// Do not lose a valid snapshot on a temporary sharing or I/O error.
		return err
	}
	var rules []string
	if err := json.Unmarshal(data, &rules); err != nil || len(rules) == 0 {
		return quarantineSnapshot(snapshot)
	}
	for _, rule := range rules {
		if _, err := windows.GUIDFromString(rule); err != nil {
			return quarantineSnapshot(snapshot)
		}
	}
	if err := setLegacyResolvers(ctx, rules, tunnelResolver, unlockerResolver); err != nil {
		return err
	}
	return safeRemoveFile(snapshot)
}

const legacyDNSComplete = "NetBridge-NRPT-OK"

func legacyDNSScript(normalized []string, previous, next string) string {
	// Pass the script over stdin without .NET constructors so it works cleanly under
	// PowerShell Constrained Language Mode and avoids Windows command-line length limits.
	// Windows PowerShell -Command - silently drops an unterminated multiline
	// statement at EOF. The blank line after the catch block is significant.
	return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
try {
    $ids = @('%s')
    $existing = @(Get-DnsClientNrptRule -ErrorAction Stop)
    foreach ($r in $existing) {
        if (($ids -contains [string]$r.Name) -and $r.Comment -eq '%s' -and @($r.NameServers).Count -eq 1 -and [string]$r.NameServers[0] -eq '%s') {
            $null = Set-DnsClientNrptRule -Name $r.Name -NameServers '%s' -ErrorAction Stop
        }
    }
    Write-Output '%s'
    exit 0
} catch {
    Write-Error $_ -ErrorAction Continue
    exit 1
}

`, strings.Join(normalized, "','"), unlockerMarker, previous, next, legacyDNSComplete)
}

func setLegacyResolvers(parentCtx context.Context, rules []string, previous, next string) error {
	if len(rules) == 0 {
		return nil
	}
	normalized := make([]string, len(rules))
	for i, value := range rules {
		guid, err := windows.GUIDFromString(value)
		if err != nil {
			return err
		}
		normalized[i] = guid.String()
	}
	code := legacyDNSScript(normalized, previous, next)

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	timeout := min(max(15*time.Second, time.Duration(len(normalized))*500*time.Millisecond), 30*time.Second)
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	return runLegacyDNSScript(ctx, code)
}

func runLegacyDNSScript(ctx context.Context, code string) error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	env, err := sanitizedSystemEnv("PSModulePath=" + filepath.Join(system, "WindowsPowerShell", "v1.0", "Modules"))
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"),
		"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "-")
	cmd.Stdin = strings.NewReader(code)
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = system
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	var out, diagnostics runtimeLogTail
	cmd.Stdout = &out
	cmd.Stderr = &diagnostics
	job, err := startManagedProcess(cmd, true)
	if err != nil {
		return fmt.Errorf("не удалось запустить обновление DNS-правил Antigravity: %w", err)
	}
	defer windows.CloseHandle(job)
	err = cmd.Wait()
	if err == nil && strings.TrimSpace(string(out.data[:out.used])) != legacyDNSComplete {
		err = errors.New("нет подтверждения выполнения сценария PowerShell")
	}
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("превышено время ожидания обновления локальных DNS-правил Antigravity: %w", ctx.Err())
		}
		if detail := extractSingBoxErrorDetail(string(diagnostics.data[:diagnostics.used]), diagnostics.truncated); detail != "" {
			return fmt.Errorf("не удалось обновить локальные DNS-правила Antigravity: %w: %s", err, detail)
		}
		return fmt.Errorf("не удалось обновить локальные DNS-правила Antigravity: %w", err)
	}
	return nil
}
