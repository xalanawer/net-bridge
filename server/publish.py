# SPDX-License-Identifier: GPL-3.0-or-later
import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

def covered_by_suffix(host, suffix_list):
    return any(host == suffix or host.endswith('.' + suffix) for suffix in suffix_list)


def compile_policy(old, new):
    excluded = {name.lower().rstrip(".") for name in old.get("exclude") or ()}
    blocked_suffixes = {h[2:] for h in excluded if h.startswith("*.")}
    def blocked_tree(host):
        return covered_by_suffix(host, blocked_suffixes)
    def excluded_host(host):
        return host in excluded or blocked_tree(host)

    all_suffixes = list(dict.fromkeys(host for host in new['suffix'] if not blocked_tree(host)))
    exact = list(dict.fromkeys(
        host for host in new['exact']
        if not excluded_host(host) and not covered_by_suffix(host, all_suffixes)
    ))
    routes_changed = (old.get('suffix', []) != all_suffixes) or (old.get('exact', []) != exact)
    old['suffix'] = all_suffixes
    old['exact'] = exact

    def policy(old_rules):
        base = [r for r in old_rules if r["outbound"] != "selected-v4" and r["match"] != "true"]
        clauses = []
        if new["publishUdp"]:
            suffixes = sorted(set(all_suffixes + [h for h in new["proxy"] if not blocked_tree(h)]))
            clauses.extend("domain(%s)" % json.dumps(h) for h in sorted(set(exact)) if not covered_by_suffix(h, suffixes))
            clauses.extend("suffix(%s)" % json.dumps(h) for h in suffixes)
            clauses.extend("cidr(%s)" % json.dumps(h) for h in sorted(set(new.get("telegramCidrs") or [])))
        if clauses:
            denied = ["suffix(%s)" % json.dumps(h[2:]) if h.startswith("*.") else "domain(%s)" % json.dumps(h)
                      for h in sorted(excluded)]
            expression = " || ".join(clauses)
            if denied:
                expression = "(" + expression + ") && !(" + " || ".join(denied) + ")"
            base.append({"outbound": "selected-v4", "match": expression})
        return base + [{"outbound": "reject", "match": "true"}]

    return routes_changed, policy


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15).stdout


def cursor(service):
    output = run('journalctl', '-u', service, '-n', '1', '--show-cursor', '--no-pager', '-o', 'cat')
    for line in output.splitlines():
        if line.startswith('-- cursor: '):
            return line[len('-- cursor: '):]
    return ''


def reload_rules(service):
    before = cursor(service)
    since = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    run('systemctl', 'kill', '--kill-whom=main', '-s', 'HUP', service)
    for _ in range(30):
        if before:
            log = run('journalctl', '-u', service, '--after-cursor=' + before, '--no-pager', '-o', 'cat')
        else:
            log = run('journalctl', '-u', service, '--since', since, '--no-pager', '-o', 'cat')
        if 'rules rejected:' in log:
            raise RuntimeError('SmartDNS rejected the candidate policy.')
        if 'rules reloaded' in log:
            run('systemctl', 'is-active', '--quiet', service)
            return
        time.sleep(0.5)
    raise RuntimeError('No reload confirmation in service journal.')


def prune_backups(path, keep=5):
    prefix = path.name + '.backup-'
    backups = sorted(
        (f for f in path.parent.iterdir() if f.name.startswith(prefix)
         and re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9]{6}", f.name[len(prefix):])
         and not f.is_symlink() and f.is_file()),
        key=lambda f: f.name,
        reverse=True,
    )
    for obsolete in backups[keep:]:
        obsolete.unlink(missing_ok=True)


def sync_dir(folder):
    if os.name == "posix":
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def commit(plans, confirm=None):
    prepared, changed = [], []
    try:
        for path, data, check, activate in plans:
            if path.is_symlink() or not path.is_file():
                raise RuntimeError("Unexpected configuration path.")
            st = path.stat()
            backup = path.with_name(path.name + '.backup-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
            fd, name = tempfile.mkstemp(prefix='routes.update-', suffix='.json', dir=path.parent)
            candidate = Path(name)
            item = (path, backup, candidate, activate)
            prepared.append(item)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
                f.write(chr(10))
                os.fchmod(f.fileno(), st.st_mode & 0o777)
                os.fchown(f.fileno(), st.st_uid, st.st_gid)
                f.flush()
                os.fsync(f.fileno())
            check(candidate)
            with open(backup, "xb") as f:
                f.write(path.read_bytes())
                os.fchmod(f.fileno(), st.st_mode & 0o777)
                os.fchown(f.fileno(), st.st_uid, st.st_gid)
                f.flush()
                os.fsync(f.fileno())
        for item in prepared:
            path, backup, candidate, activate = item
            os.replace(candidate, path)
            changed.append(item)
            sync_dir(path.parent)
            activate()
        if confirm is not None:
            confirm()
    except Exception as error:
        failures = []
        for path, backup, candidate, activate in reversed(changed):
            try:
                shutil.copy2(backup, candidate)
                st = backup.stat()
                os.chown(candidate, st.st_uid, st.st_gid)
                if os.name == "posix":
                    with candidate.open("rb") as restored:
                        os.fsync(restored.fileno())
                os.replace(candidate, path)
                sync_dir(path.parent)
                activate()
            except Exception:
                failures.append(path.name)
        if failures:
            raise RuntimeError("Check retained backups for " + ", ".join(failures)) from error
        raise
    finally:
        for _, _, candidate, _ in prepared:
            candidate.unlink(missing_ok=True)
    for path, _, _, _ in prepared:
        try:
            prune_backups(path)
        except OSError:
            pass


def config_digest(path):
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("Unexpected configuration path.")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_policy_state(state_path):
    if state_path.is_symlink():
        raise RuntimeError("Unexpected policy receipt path.")
    if state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if not isinstance(state, dict) or type(state.get("version")) is not int or state["version"] < 1:
            raise RuntimeError("Invalid policy receipt.")
        return state
    return {}


def confirmed_receipt(state, operation, smart, relay):
    if not operation or state.get("operation") != operation or not state.get("smartdns"):
        return {}
    if state.get("smartConfig") != config_digest(smart):
        return {}
    if relay.is_symlink() or state.get("hysteria") != relay.exists():
        return {}
    run("systemctl", "is-active", "--quiet", "netbridge-smartdns.service")
    if relay.exists():
        if state.get("relayConfig") != config_digest(relay):
            return {}
        run("systemctl", "is-active", "--quiet", "netbridge-hysteria.service")
    return {k: state[k] for k in ("version", "operation", "policySha256")}


def write_policy_state(state_path, policy_hash, operation, smart, relay):
    prev = read_policy_state(state_path)
    version = prev.get("version", 0) + int(prev.get("policySha256") != policy_hash)
    record = {
        "version": version,
        "policySha256": policy_hash,
        "updatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "smartdns": True,
        "hysteria": relay.exists(),
        "operation": operation,
        "smartConfig": config_digest(smart),
        "relayConfig": config_digest(relay) if relay.exists() else "",
    }
    fd, name = tempfile.mkstemp(prefix='.policy-state-', suffix='.json', dir=state_path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(record, f, indent=2)
            f.write('\n')
            os.fchmod(f.fileno(), 0o600)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, state_path)
        sync_dir(state_path.parent)
    finally:
        tmp.unlink(missing_ok=True)
    return record


def main():
    import fcntl
    if hasattr(signal, 'SIGHUP'):
        # Survive an SSH drop during atomic policy commit or rollback.
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    os.umask(0o077)
    p = Path('/etc/netbridge-smartdns/routes.json')
    state_path = Path('/etc/netbridge-smartdns/.policy-state.json')
    service = 'netbridge-smartdns.service'
    binary = '/opt/netbridge-smartdns/smartdns'
    payload = base64.b64decode('__PAYLOAD__', validate=True)
    new = json.loads(payload)
    for field in ('exact', 'suffix', 'proxy'):
        if new.get(field) is None:
            new[field] = []
    lock = open('/run/netbridge-dns-routes.lock', 'a', encoding='ascii')
    fcntl.flock(lock, fcntl.LOCK_EX)
    old = json.loads(p.read_text(encoding='utf-8'))
    if ipaddress.ip_address(new["endpoint"]) not in [ipaddress.ip_address(old[k]) for k in ("ipv4","ipv6") if old.get(k)]:
        raise SystemExit("SSH target does not advertise the configured relay IP.")
    path = Path('/etc/netbridge-hysteria/config.json')
    operation = "__PUBLISH_OPERATION__"
    previous = read_policy_state(state_path)
    if new.get("queryOnly"):
        state = confirmed_receipt(previous, operation, p, path)
        print("NB-STATE " + json.dumps(state, separators=(',', ':')), flush=True)
        return
    # An interrupted activation can leave new bytes on disk with an old
    # running service. Re-activate changed files before signing off a retry.
    smart_drift = previous.get("smartConfig") != config_digest(p)
    routes_changed, policy = compile_policy(old, new)
    plans = []
    run('systemctl', 'is-active', '--quiet', service)
    if routes_changed or smart_drift:
        plans.append((p, old, lambda file: run(binary, '-rules', str(file), '-allow-plain-doh', '-publish', '-check'), lambda: reload_rules(service)))

    if path.is_symlink():
        raise RuntimeError('Unexpected Hysteria path.')
    if new['publishUdp'] and not path.is_file():
        raise SystemExit('Missing Hysteria configuration. No routes applied.')
    hysteria_present = path.exists()
    if hysteria_present:
        config = json.loads(path.read_text(encoding='utf-8'))
        saved = config["acl"]["rules"]
        rules = policy(saved)
        run('systemctl', 'is-active', '--quiet', 'netbridge-hysteria.service')
        if rules != saved or previous.get("relayConfig") != config_digest(path):
            config["acl"]["rules"] = rules
            relay_service = 'netbridge-hysteria.service'

            def verify_relay(file):
                out = run('/opt/netbridge-hysteria/hysteria', 'acl', 'test', '-c', str(file), '--proto', 'udp', '127.0.0.1:123')
                if not any(line.strip() == 'Outbound:  reject' for line in out.splitlines()):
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

            plans.append((path, config, verify_relay, restart_relay))
    digest = hashlib.sha256(payload).hexdigest()
    state = {}

    def confirm():
        state.update(write_policy_state(state_path, digest, operation, p, path))

    commit(plans, confirm)
    print(f"NB-APPLIED {digest} {state['version']}", flush=True)


if __name__ == "__main__":
    main()
