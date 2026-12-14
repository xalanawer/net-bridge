@echo off
setlocal DisableDelayedExpansion
set "NB_UPDATER=%~f0"
if not "%~1"=="" set "NB_PROFILE=%~1"
if not "%~2"=="" set "NB_SSH_HOST=%~2"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; try { $s=[IO.File]::ReadAllText($env:NB_UPDATER); $m=':NETBRIDGE_POWERSHELL'; $i=$s.LastIndexOf($m); & ([scriptblock]::Create($s.Substring($i+$m.Length))); exit 0 } catch { [Console]::Error.WriteLine($_.ToString()); exit 1 }"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" echo Update failed. See the error above.
exit /b %RC%
:NETBRIDGE_POWERSHELL
$ErrorActionPreference = 'Stop'
$profile = $env:NB_PROFILE
if (!$profile) {
    $root = [IO.Path]::GetDirectoryName($env:NB_UPDATER)
    $profile = Join-Path $root 'client.local.json'
    if (!(Test-Path -LiteralPath $profile -PathType Leaf)) {
        $profile = Join-Path $env:LOCALAPPDATA 'NetBridge\client.json'
    }
}
$sshHost = $env:NB_SSH_HOST
if (!$sshHost) { $sshHost = 'proxy' }
if ($sshHost -notmatch '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$') {
    throw "Invalid NB_SSH_HOST target: $sshHost"
}
$utf8 = [System.Text.UTF8Encoding]::new($false)

if (!(Test-Path -LiteralPath $profile -PathType Leaf)) { throw "Save the profile in NetBridge first. Profile not found: $profile" }
$ssh = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
if (!(Test-Path -LiteralPath $ssh -PathType Leaf)) { throw "Windows OpenSSH client not found at $ssh" }
$c = Get-Content -LiteralPath $profile -Raw -Encoding UTF8 | ConvertFrom-Json
if ($c.dnsDomains -isnot [string]) { throw 'Profile is missing dnsDomains. Save the profile from NetBridge first.' }
$rules = @{exact = @(); suffix = @(); proxy = @(); telegramCidrs = @(); publishUdp = [bool]$c.udpEnabled}
$inputs = @(@{text = $c.dnsDomains; key = 'exact'})
if ($rules.publishUdp) { $inputs += @{text = $c.proxyDomains; key = 'proxy'} }
foreach ($inputList in $inputs) {
    foreach ($line in ($inputList.text -split '\r?\n')) {
        $domain = $line.Trim().ToLowerInvariant()
        if (!$domain -or $domain.StartsWith('#')) { continue }
        $key = $inputList.key
        if ($domain.StartsWith('*.')) {
            if ($key -eq 'exact') { $key = 'suffix' }
            $domain = $domain.Substring(2)
        }
        $domain = $domain.TrimEnd('.')
        $parsedIP = $null
        if ($domain.Contains('..') -or [System.Net.IPAddress]::TryParse($domain, [ref]$parsedIP) -or
            $domain -notmatch '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$' -or
            ($domain.Split('.')[-1] -notmatch '[a-z]')) { throw "Invalid domain: $line" }
        $rules[$key] += $domain
    }
}
$tgApex = @('telegram.org', 't.me', 'telegram.me', 'telegram.dog')
$allHosts = @($rules.proxy) + @($rules.exact) + @($rules.suffix)
if ($rules.publishUdp -and ($allHosts | Where-Object {
    $h = $_
    $tgApex | Where-Object { $h -eq $_ -or $h.EndsWith(".$_") }
})) {
    $rules.telegramCidrs = @('91.108.56.0/22','91.108.4.0/22','91.108.8.0/22','91.108.16.0/22','91.108.12.0/22','149.154.160.0/20','91.105.192.0/23','91.108.20.0/22','185.76.151.0/24')
}
$payload = [Convert]::ToBase64String($utf8.GetBytes(($rules | ConvertTo-Json -Depth 3 -Compress)))
$remote = @'
import base64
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


excluded_exact = {h for h in old.get('exclude', ()) if not h.startswith('*.')}
excluded_suffix = [h[2:] for h in old.get('exclude', ()) if h.startswith('*.')]


def is_excluded(host):
    return host in excluded_exact or covered_by_suffix(host, excluded_suffix)


all_suffixes = list(dict.fromkeys(host for host in new['suffix'] if not is_excluded(host)))
exact = list(dict.fromkeys(
    host for host in new['exact']
    if not is_excluded(host) and not covered_by_suffix(host, all_suffixes)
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
        filter_arg = ('--after-cursor=' + before) if before else ('--since=' + since)
        log = run('journalctl', '-u', service, filter_arg, '--no-pager', '-o', 'cat')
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
    print('Server backup:', backup, flush=True)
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
            print('Update failed; restoring server backup.', flush=True)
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
    print('Smart DNS rules reloaded.', flush=True)
else:
    print('All DNS/SNI domains in the profile are already published.', flush=True)

if new.get('publishUdp'):
    path = Path('/etc/netbridge-hysteria/config.json')
    if not path.exists():
        raise SystemExit('Hysteria 2 configuration not found. DNS/SNI update is complete.')
    config = json.loads(path.read_text(encoding='utf-8'))
    saved = config['acl']['rules']
    rules = [r for r in saved if r['outbound'] != 'selected-v4' and r['match'] != 'true']
    clauses = []
    udp_suffixes = [h for h in sorted(set(new['suffix'] + new['proxy'])) if not is_excluded(h)]
    for host in sorted(set(new['exact'])):
        if not is_excluded(host) and not covered_by_suffix(host, udp_suffixes):
            clauses.append('domain(%s)' % json.dumps(host))
    for host in udp_suffixes:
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
                raise RuntimeError('Hysteria ACL test did not reject loopback destination.')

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
        print('Hysteria 2 domain allowlist updated.', flush=True)
    else:
        print('Hysteria 2 domain allowlist is up to date.', flush=True)
'@
$remote = $remote.Replace('__PAYLOAD__', $payload)
Write-Host "Publishing DNS/SNI domains through SSH profile $sshHost ..."
$remote | & $ssh -T -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes -- $sshHost 'if [ "$(id -u)" = 0 ]; then exec python3 -; else exec sudo -n python3 -; fi'
if ($LASTEXITCODE -ne 0) { throw "SSH/server update failed (exit $LASTEXITCODE)." }
& (Join-Path $env:SystemRoot 'System32\ipconfig.exe') /flushdns | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host 'Windows DNS cache could not be flushed. Reconnect NetBridge to flush it.' }
