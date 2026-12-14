// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

var validSSHHostPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)

const remoteDomainSyncScript = `import base64
import fcntl
import json
import os
import shutil
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import Path

os.umask(0o077)
p = Path('/etc/netbridge-smartdns/routes.json')
service = 'netbridge-smartdns.service'
binary = '/opt/netbridge-smartdns/smartdns'
new = json.loads(base64.b64decode('__PAYLOAD__').decode('utf-8-sig'))
lock = open('/run/netbridge-dns-routes.lock', 'a', encoding='ascii')
fcntl.flock(lock, fcntl.LOCK_EX)
old = json.loads(p.read_text(encoding='utf-8'))
if not old.get('ipv4') and not old.get('ipv6'):
    raise SystemExit('Active server has no advertised IP; refusing update.')


def covered_by_suffix(host, suffix_list):
    return any(host == suffix or host.endswith('.' + suffix) for suffix in suffix_list)


excluded = set(old.get('exclude', ()))
all_suffixes = list(dict.fromkeys(host for host in new['suffix'] if host not in excluded))
exact = list(dict.fromkeys(
    host for host in new['exact']
    if host not in excluded and not covered_by_suffix(host, all_suffixes)
))
routes_changed = (old.get('suffix', []) != all_suffixes) or (old.get('exact', []) != exact)
old['suffix'] = all_suffixes
old['exact'] = exact


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE).stdout


def cursor():
    output = run('journalctl', '-u', service, '-n', '1', '--show-cursor', '--no-pager', '-o', 'cat')
    for line in output.splitlines():
        if line.startswith('-- cursor: '):
            return line[len('-- cursor: '):]
    return ''


def reload_rules():
    before = cursor()
    since = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    run('systemctl', 'kill', '--kill-whom=main', '-s', 'HUP', service)
    for _ in range(30):
        if before:
            log = run('journalctl', '-u', service, '--after-cursor=' + before, '--no-pager', '-o', 'cat')
        else:
            log = run('journalctl', '-u', service, '--since', since, '--no-pager', '-o', 'cat')
        if 'rules rejected:' in log:
            raise RuntimeError(log.strip())
        if 'rules reloaded' in log:
            run('systemctl', 'is-active', '--quiet', service)
            return
        time.sleep(0.5)
    raise RuntimeError('No reload confirmation in service journal.')


def prune_backups(path, keep=5):
    prefix = path.name + '.backup-'
    backups = sorted(
        (f for f in path.parent.iterdir() if f.is_file() and f.name.startswith(prefix)),
        key=lambda f: f.name,
        reverse=True,
    )
    for obsolete in backups[keep:]:
        obsolete.unlink(missing_ok=True)


def update_rules(path, data, check, activate):
    st = path.stat()
    backup = path.with_name(path.name + '.backup-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
    with open(backup, 'wb') as dst:
        os.fchmod(dst.fileno(), st.st_mode & 0o777)
        dst.write(path.read_bytes())
        dst.flush()
        os.fsync(dst.fileno())
    os.chown(backup, st.st_uid, st.st_gid)
    fd, name = tempfile.mkstemp(prefix='routes.update-', suffix='.json', dir=path.parent)
    candidate = Path(name)
    installed = False
    try:
        os.fchmod(fd, st.st_mode & 0o777)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(json.dumps(data, indent=2) + '\n')
            f.flush()
            os.fsync(f.fileno())
        os.chown(candidate, st.st_uid, st.st_gid)
        check(candidate)
        os.replace(candidate, path)
        installed = True
        activate()
        prune_backups(path, keep=5)
    except Exception:
        if installed:
            shutil.copyfile(backup, candidate)
            os.chmod(candidate, st.st_mode & 0o777)
            os.chown(candidate, st.st_uid, st.st_gid)
            os.replace(candidate, path)
            activate()
        raise
    finally:
        candidate.unlink(missing_ok=True)


if routes_changed:
    run('systemctl', 'is-active', '--quiet', service)
    update_rules(p, old, lambda file: run(binary, '-rules', str(file), '-allow-plain-doh', '-publish', '-check'), reload_rules)

if new.get('publishUdp'):
    path = Path('/etc/netbridge-hysteria/config.json')
    if path.exists():
        config = json.loads(path.read_text(encoding='utf-8'))
        saved = config['acl']['rules']
        rules = [r for r in saved if r['outbound'] != 'selected-v4' and r['match'] != 'true']
        clauses = []
        filtered_proxy = [host for host in new['proxy'] if host not in excluded]
        combined_suffixes = sorted(set(all_suffixes + filtered_proxy))
        for host in sorted(set(exact)):
            if not covered_by_suffix(host, combined_suffixes):
                clauses.append('domain(%s)' % json.dumps(host))
        for host in combined_suffixes:
            clauses.append('suffix(%s)' % json.dumps(host))
        if new.get('telegramCidrs'):
            for cidr in sorted(set(new['telegramCidrs'])):
                clauses.append('cidr(%s)' % json.dumps(cidr))
        if clauses:
            rules.append({'outbound': 'selected-v4', 'match': ' || '.join(clauses)})
        rules.append({'outbound': 'reject', 'match': 'true'})
        if rules != saved:
            config['acl']['rules'] = rules
            relay_service = 'netbridge-hysteria.service'
            run('systemctl', 'is-active', '--quiet', relay_service)

            def verify_relay(file):
                out = run('/opt/netbridge-hysteria/hysteria', 'acl', 'test', '-c', str(file), '--proto', 'udp', '127.0.0.1:123')
                if 'reject' not in out.lower():
                    raise RuntimeError('Hysteria ACL test did not reject loopback target.')

            def restart_relay():
                run('systemctl', 'restart', relay_service)
                expected = config['listen']
                for _ in range(20):
                    if expected in run('ss', '-H', '-lun', 'sport = :' + expected.rsplit(':', 1)[1]):
                        run('systemctl', 'is-active', '--quiet', relay_service)
                        return
                    time.sleep(0.25)
                raise RuntimeError('No Hysteria UDP listener after restart.')

            update_rules(path, config, verify_relay, restart_relay)
`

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

func publishDomains(ctx context.Context, profile string) error {
	c, err := loadConfig(profile)
	if err != nil {
		return err
	}
	dnsExact, dnsSuffix, err := parseDomainRules(c.DNSDomains)
	if err != nil {
		return fmt.Errorf("список DNS: %w", err)
	}
	proxyDomains := []string{}
	telegramV4 := []string{}
	if c.UDPEnabled {
		proxyDomains, err = domainRules(c.ProxyDomains)
		if err != nil {
			return fmt.Errorf("список Proxy: %w", err)
		}
		if hasTelegramDomainExactSuffix(dnsExact, append(slices.Clone(dnsSuffix), proxyDomains...)) {
			telegramV4, _ = telegramSplitCIDRs()
		}
	}
	sshHost := strings.TrimSpace(os.Getenv("NB_SSH_HOST"))
	if sshHost == "" {
		sshHost = "proxy"
	}
	if !validSSHHostPattern.MatchString(sshHost) {
		return fmt.Errorf("некорректное имя SSH-хоста: %q", sshHost)
	}
	sshExe, err := resolveOpenSSHExecutable()
	if err != nil {
		return err
	}
	payloadJSON, err := json.Marshal(map[string]any{
		"exact":         dnsExact,
		"suffix":        dnsSuffix,
		"proxy":         proxyDomains,
		"telegramCidrs": telegramV4,
		"publishUdp":    c.UDPEnabled,
	})
	if err != nil {
		return err
	}
	script := strings.Replace(remoteDomainSyncScript, "__PAYLOAD__", base64.StdEncoding.EncodeToString(payloadJSON), 1)

	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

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
		return fmt.Errorf("не удалось запустить SSH: %w", err)
	}
	defer windows.CloseHandle(job)
	err = cmd.Wait()
	if err == nil {
		flushWindowsDNS()
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("публикация через SSH прервана: %w", ctx.Err())
	}
	detail := sanitizeErrorDetail(strings.TrimSpace(out.String()))
	if detail == "" {
		detail = err.Error()
	}
	return fmt.Errorf("ошибка публикации через SSH: %s", detail)
}
