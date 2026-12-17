# SPDX-License-Identifier: GPL-3.0-or-later

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import gzip
import hmac
import ssl
import io
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


ROOT = Path("/etc/netbridge-selfhost")
BIN = Path("/opt/netbridge-selfhost")
SYSTEMD = Path("/etc/systemd/system")
LOCK_PATH = Path("/run/netbridge-selfhost.lock")
SYSCTL_CONF = Path("/etc/sysctl.d/99-netbridge-udp.conf")
SYSCTL_MARKER = "# Managed by NetBridge Self-Hosted"
JOURNALD_CONF = Path("/etc/systemd/journald.conf.d/99-netbridge-limit.conf")
JOURNALD_CONTENT = f"{SYSCTL_MARKER}\n[Journal]\nSystemMaxUse=200M\nMaxRetentionSec=14day\n"
JSON_BEGIN = "__NETBRIDGE_JSON_BEGIN__"
JSON_END = "__NETBRIDGE_JSON_END__"
MIN_SYSTEMD_VERSION = 247
UDP_BUFFER_BYTES = 16777216
LEGACY_UDP_BUFFER_BYTES = 7500000
UDP_DEFAULT_BYTES = 1048576
NETDEV_BACKLOG = 4096
SYSCTL_MIN_INT_TARGETS = (
    ("net.core.rmem_max", UDP_BUFFER_BYTES),
    ("net.core.wmem_max", UDP_BUFFER_BYTES),
    ("net.core.rmem_default", UDP_DEFAULT_BYTES),
    ("net.core.wmem_default", UDP_DEFAULT_BYTES),
    ("net.core.netdev_max_backlog", NETDEV_BACKLOG),
)
SYSCTL_FIXED_TARGETS = (
    ("net.core.default_qdisc", "fq"),
    ("net.ipv4.tcp_congestion_control", "bbr"),
    ("net.ipv4.tcp_mtu_probing", "1"),
    ("net.ipv4.tcp_slow_start_after_idle", "0"),
    ("net.ipv4.tcp_fastopen", "3"),
    ("net.ipv4.tcp_rmem", "4096 131072 16777216"),
    ("net.ipv4.tcp_wmem", "4096 65536 16777216"),
)
SERVICE = "netbridge-selfhost.service"
DNS_SERVICE = "netbridge-selfhost-dns.service"
SNI_SERVICE = "netbridge-selfhost-sni.service"
DNS_PORT = 28054
REINSTALL_CONFIRMATIONS = ("ПЕРЕУСТАНОВИТЬ", "REINSTALL")
EXTRA_SBIN_PATH = "/usr/local/sbin:/usr/sbin:/sbin"
HYSTERIA = (
    "https://github.com/apernet/hysteria/releases/download/app/v2.14.0/hysteria-linux-amd64",
    "fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2",
)
DNSPROXY = (
    "https://github.com/AdguardTeam/dnsproxy/releases/download/v0.87.1/dnsproxy-linux-amd64-v0.87.1.tar.gz",
    "44dbf6dd02085f669829072abb8af9c4bcc6a3db4f079e4c102a4b3439b6a1bc",
)
DNSPROXY_BINARY_SHA256 = "30d65af72d0fb8c127e39b23b7dcb77900169ae59eef22703c16395c9f461fe8"
MAX_DOWNLOAD = 48 << 20
RESERVED_V4 = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/3",
)
RESERVED_V6 = (
    # NOTE: Do NOT add "::ffff:0:0/96" to Hysteria 2 ACL cidr() rules — Go's net.IPNet
    # represents IPv4 addresses in 16-byte IPv4-mapped form, so cidr("::ffff:0:0/96")
    # matches and rejects every IPv4 destination on the internet.
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)
RESERVED = (*RESERVED_V4, *RESERVED_V6)
RESERVED_V4_NETWORKS = tuple(ipaddress.IPv4Network(cidr) for cidr in RESERVED_V4)
MANAGED_ROOT_FILES = ("config.json", "server.crt", "server.key", "public-ip", "firewalld-port", "ufw-rule", "guests.json")
MANAGED_BIN_FILES = ("hysteria", "dnsproxy")


def enriched_path():
    current = os.environ.get("PATH", "")
    parts = [p for p in current.split(os.pathsep) if p]
    for extra in EXTRA_SBIN_PATH.split(":"):
        if extra not in parts:
            parts.append(extra)
    return os.pathsep.join(parts)


def find_tool(name):
    return shutil.which(name, path=enriched_path())


def command(*args, check=True):
    env = {**os.environ, "LC_ALL": "C", "PATH": enriched_path()}
    result = subprocess.run(args, capture_output=True, text=True, timeout=40, check=False, env=env)
    if check and result.returncode:
        if Path(args[0]).name == "hysteria":
            # Config parser diagnostics can include the account configuration.
            raise RuntimeError(f"Hysteria configuration check failed ({result.returncode}).")
        raise RuntimeError(f"{Path(args[0]).name} failed ({result.returncode}): {result.stderr.strip()[:500]}")
    return result


def is_valid_port(port):
    return type(port) is int and 1 <= port <= 65535


def parse_public_ipv4(value):
    if not isinstance(value, str):
        raise RuntimeError("A public IPv4 address is required.")
    try:
        ip = ipaddress.IPv4Address(value.strip())
    except ValueError as exc:
        raise RuntimeError("A public IPv4 address is required.") from exc
    if not ip.is_global or ip.is_multicast or any(ip in net for net in RESERVED_V4_NETWORKS):
        raise RuntimeError("A public IPv4 address is required.")
    return str(ip)


def check_systemd_version(min_version=MIN_SYSTEMD_VERSION):
    output = command("systemctl", "--version").stdout
    first = output.splitlines()[0] if output else ""
    match = re.search(r"systemd\s+(\d+)", first)
    if not match:
        raise RuntimeError("Could not determine the systemd version on this VPS.")
    version = int(match.group(1))
    if version < min_version:
        raise RuntimeError(
            f"systemd {version} is too old; NetBridge Self-Hosted requires systemd >= {min_version} "
            "(Ubuntu 22.04+, Debian 11+, or equivalent)."
        )
    return version


class _HTTPSOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme.lower() != "https":
            raise urllib.error.URLError(f"Refused non-HTTPS redirect to {parsed.scheme!r}")
        return super().redirect_request(req, fp, code, msg, headers, target)


def downloaded(spec, name):
    url, expected_sha = spec
    if urllib.parse.urlsplit(url).scheme.lower() != "https":
        raise RuntimeError(f"{name} download URL must use HTTPS.")
    opener = urllib.request.build_opener(_HTTPSOnlyRedirectHandler())
    last_err = None
    for attempt in range(3):
        try:
            with opener.open(url, timeout=30) as reply:
                data = reply.read(MAX_DOWNLOAD + 1)
            break
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < 2:
                time.sleep(0.5 * (attempt + 1))
    else:
        raise RuntimeError(f"Failed to download {name}: {last_err}") from last_err
    if len(data) > MAX_DOWNLOAD or hashlib.sha256(data).hexdigest() != expected_sha:
        raise RuntimeError(f"{name} download did not match its SHA-256.")
    return data


def dnsproxy_binary(archive):
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        binaries = [m for m in tar if m.isfile() and Path(m.name).name == "dnsproxy"]
        if len(binaries) != 1 or binaries[0].size > MAX_DOWNLOAD:
            raise RuntimeError("The dnsproxy archive has an unexpected layout.")
        with tar.extractfile(binaries[0]) as stream:
            binary = stream.read()
    if hashlib.sha256(binary).hexdigest() != DNSPROXY_BINARY_SHA256:
        raise RuntimeError("The extracted dnsproxy executable did not match its SHA-256.")
    return binary


def staging_root():
    parent = BIN.parent
    parent.mkdir(parents=True, exist_ok=True)
    return str(parent)


def apply_selinux_context(paths):
    if not find_tool("selinuxenabled"):
        return
    if command("selinuxenabled", check=False).returncode != 0:
        return
    # Do not replace persistent operator SELinux policy. Apply only to
    # our executable files, including on reinstall.
    if find_tool("chcon"):
        for path in paths:
            command("chcon", "-t", "bin_t", str(path), check=False)


def prepare_unit(name, content, port):
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    if name not in (SERVICE, SNI_SERVICE) or port < 1024:
        return normalized
    lines = []
    for line in normalized.splitlines():
        stripped = line.strip()
        if stripped == "AmbientCapabilities=CAP_NET_BIND_SERVICE":
            continue
        if stripped == "CapabilityBoundingSet=CAP_NET_BIND_SERVICE":
            lines.append("CapabilityBoundingSet=")
            continue
        lines.append(line)
    suffix = "\n" if normalized.endswith("\n") else ""
    return "\n".join(lines) + suffix


def generate_certificate(ip, cert_path, key_path):
    cn = f"svc-{secrets.token_hex(6)}.internal"
    command(
        "openssl", "req", "-new", "-x509", "-nodes",
        "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-days", "1825",
        "-subj", f"/CN={cn}",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "keyUsage=critical,digitalSignature",
        "-addext", "extendedKeyUsage=serverAuth",
        "-addext", f"subjectAltName=IP:{ip}",
        "-keyout", str(key_path), "-out", str(cert_path),
    )


def certificate_not_after(cert_path):
    if not find_tool("openssl") or not cert_path.is_file():
        return ""
    res = command("openssl", "x509", "-noout", "-enddate", "-in", str(cert_path), check=False)
    if res.returncode != 0:
        return ""
    for line in (getattr(res, "stdout", "") or "").splitlines():
        if line.startswith("notAfter="):
            raw = line.split("=", 1)[1].strip()
            for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
                try:
                    dt = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
                    return dt.strftime("%Y-%m-%d")
                except ValueError:
                    continue
    return ""


def confirm_port(address, port, kind):
    try:
        with socket.socket(socket.AF_INET, kind) as listener:
            listener.bind((address, port))
    except OSError as exc:
        raise RuntimeError(f"Port {address}:{port} is already in use or unavailable.") from exc


def make_config(ip, port, local_ips, accounts):
    denied = [*RESERVED, *(address + "/32" for address in sorted({ip, *local_ips}))]
    return {
        "listen": f"0.0.0.0:{port}",
        "tls": {
            "cert": f"/run/credentials/{SERVICE}/server.crt",
            "key": f"/run/credentials/{SERVICE}/server.key",
        },
        "auth": {"type": "userpass", "userpass": accounts},
        "masquerade": {
            "type": "string",
            "string": {
                "content": "Not Found",
                "headers": {"content-type": "text/plain"},
                "statusCode": 404,
            },
        },
        "resolver": {"type": "udp", "udp": {"addr": f"127.0.0.1:{DNS_PORT}", "timeout": "5s"}},
        "udpIdleTimeout": "60s",
        "quic": {
            "initStreamReceiveWindow": 16777216,
            "maxStreamReceiveWindow": 16777216,
            "initConnReceiveWindow": 33554432,
            "maxConnReceiveWindow": 33554432,
            "maxIdleTimeout": "30s",
            "maxIncomingStreams": 1024,
            "disablePathMTUDiscovery": False,
        },
        "outbounds": [{"name": "public-v4", "type": "direct", "direct": {"mode": "4"}}],
        "acl": {"rules": [
            {"outbound": "public-v4", "match": f'proto == "tcp" && dst.host == "127.0.0.1" && dst.port == {DNS_PORT}'},
            {"outbound": "reject", "match": "dst.port == 53"},
            {"outbound": "reject", "match": 'proto == "tcp" && (dst.port == 25 || dst.port == 465 || dst.port == 587)'},
            {"outbound": "reject", "match": " || ".join(f'cidr("{address}")' for address in denied)},
            {"outbound": "public-v4", "match": 'dst.ipv4 != ""'},
            {"outbound": "reject", "match": "true"},
        ]},
    }


def check_policy(binary, config):
    for proto, endpoint, expected in (
        ("tcp", f"127.0.0.1:{DNS_PORT}", "public-v4"),
        ("udp", f"127.0.0.1:{DNS_PORT}", "reject"),
        ("tcp", "1.1.1.1:443", "public-v4"),
        ("udp", "35.217.26.31:50005", "public-v4"),
        ("tcp", "10.0.0.1:443", "reject"),
        ("udp", "1.1.1.1:53", "reject"),
        ("tcp", "1.1.1.1:25", "reject"),
        ("tcp", "1.1.1.1:465", "reject"),
        ("tcp", "1.1.1.1:587", "reject"),
    ):
        output = command(str(binary), "acl", "test", "-c", str(config), "--proto", proto, endpoint).stdout
        if not any(line.startswith(f"Outbound:  {expected}") for line in output.splitlines()):
            raise RuntimeError(f"Server ACL validation failed for {endpoint}.")


def wait_ready(port):
    for _ in range(35):
        online = all(command("systemctl", "is-active", "--quiet", name, check=False).returncode == 0
                     for name in (SERVICE, DNS_SERVICE))
        listening = command("ss", "-H", "-lun", f"sport = :{port}").stdout.strip()
        if online and listening:
            try:
                with socket.create_connection(("127.0.0.1", DNS_PORT), timeout=0.5):
                    return
            except OSError:
                pass
        time.sleep(0.2)
    raise RuntimeError(f"Services failed to open UDP/{port} and the local DNS listener.")


def installed_profile(ip, port):
    config = json.loads((ROOT / "config.json").read_text())
    if config["listen"] != f"0.0.0.0:{port}" or (ROOT / "public-ip").read_text().strip() != ip:
        raise RuntimeError("This VPS already has a NetBridge Self-Hosted setup at a different endpoint.")
    wait_ready(port)
    cert_path = ROOT / "server.crt"
    certificate = cert_path.read_text()
    accounts = config["auth"]["userpass"]

    def profile(name):
        return {
            "server": ip, "port": port, "serverName": ip,
            "certificate": certificate, "password": f"{name}:{accounts[name]}",
        }

    result = {"owner": profile("owner"), "friend": profile("friend")}
    not_after = certificate_not_after(cert_path)
    if not_after:
        result["certificateNotAfter"] = not_after
    return result


def replace_private_json(path, value):
    replace_file(path, json.dumps(value, indent=2).encode(), 0o600)


EXPIRY_SERVICE = "netbridge-guest-expiry.service"
EXPIRY_TIMER = "netbridge-guest-expiry.timer"


def expiry_files():
    return (ROOT / "guest-expiry.py", SYSTEMD / EXPIRY_SERVICE, SYSTEMD / EXPIRY_TIMER)


def artifact_paths():
    return (
        *expiry_files(),
        ROOT / "sni-state.json", BIN / "sni", SYSTEMD / SNI_SERVICE,
        *(ROOT / name for name in (*MANAGED_ROOT_FILES, "removal.json")),
        *(BIN / name for name in MANAGED_BIN_FILES),
        SYSTEMD / SERVICE, SYSTEMD / DNS_SERVICE,
    )


def check_managed_paths():
    for path in (ROOT, BIN, *artifact_paths()):
        if path.is_symlink():
            raise RuntimeError("Unexpected symlink in the Self-Hosted installation.")
        if not path.exists():
            continue
        if not (path.is_dir() if path in (ROOT, BIN) else path.is_file()):
            raise RuntimeError("Unexpected file type in the Self-Hosted installation.")
        if os.name == "posix":
            info = path.stat()
            forbidden_bits = 0o077 if (path == ROOT or path.parent == ROOT) else 0o022
            if info.st_uid != os.geteuid() or info.st_mode & forbidden_bits:
                raise RuntimeError("Unsafe owner or permissions in the Self-Hosted installation.")


def managed_files():
    return (
        *(ROOT / name for name in ("config.json", "server.crt", "server.key", "public-ip")),
        *(BIN / name for name in MANAGED_BIN_FILES),
        SYSTEMD / SERVICE, SYSTEMD / DNS_SERVICE,
    )


def any_managed_artifact():
    return any(p.exists() or p.is_symlink() for p in artifact_paths())


def discover(request):
    ip = parse_public_ipv4(request["ip"])
    check_managed_paths()
    state = pending_change()
    if state:
        if state["endpoint"]["ip"] != ip:
            raise RuntimeError("Pending operation belongs to a different VPS.")
        return {"kind": "pending", **state["endpoint"]}
    if any_managed_artifact():
        required = managed_files()
        if (ROOT / "removal.json").exists() or not all(p.is_file() and not p.is_symlink() for p in required):
            raise RuntimeError("The Self-Hosted setup is incomplete. Finish its removal or restore it before continuing.")
        stored_ip = (ROOT / "public-ip").read_text().strip()
        listen = json.loads((ROOT / "config.json").read_text())["listen"]
        host, port_text = listen.rsplit(":", 1)
        port = int(port_text)
        if host != "0.0.0.0" or stored_ip != ip or not is_valid_port(port):
            raise RuntimeError("The installed Self-Hosted endpoint does not match this VPS address.")
        cert_path = ROOT / "server.crt"
        result = {
            "kind": "managed", "ip": ip, "port": port,
            "certificateSha256": hashlib.sha256(cert_path.read_bytes()).hexdigest(),
        }
        not_after = certificate_not_after(cert_path)
        if not_after:
            result["certificateNotAfter"] = not_after
        return result
    legacy = any(path.exists() for path in (
        Path("/etc/netbridge-smartdns"), Path("/etc/netbridge-hysteria"),
        SYSTEMD / "netbridge-naive.service", SYSTEMD / "netbridge-ingress.service",
    ))
    return {"kind": "legacy" if legacy else "new", "ip": ip}


def managed_endpoint(request):
    address = parse_public_ipv4(request["ip"])
    port = request.get("port")
    fingerprint = request.get("certificateSha256", "")
    if (not is_valid_port(port) or not isinstance(fingerprint, str) or len(fingerprint) != 64 or
            any(char not in "0123456789abcdef" for char in fingerprint)):
        raise RuntimeError("The operation requires the original NetBridge service endpoint and certificate.")
    check_managed_paths()
    return {"ip": address, "port": port, "certificateSha256": fingerprint}


def verify_installed(endpoint):
    config = json.loads((ROOT / "config.json").read_text())
    if ((ROOT / "public-ip").read_text().strip() != endpoint["ip"] or
            config["listen"] != f'0.0.0.0:{endpoint["port"]}' or
            hashlib.sha256((ROOT / "server.crt").read_bytes()).hexdigest() != endpoint["certificateSha256"]):
        raise RuntimeError("This VPS instance does not match the saved NetBridge profile.")
    if not all((SYSTEMD / name).is_file() for name in (SERVICE, DNS_SERVICE)):
        raise RuntimeError("The NetBridge systemd units are missing.")
    return config


def attach(request):
    endpoint = managed_endpoint(request)
    if (ROOT / "removal.json").exists():
        raise RuntimeError("Finish removing the current NetBridge installation first.")
    verify_installed(endpoint)
    return installed_profile(endpoint["ip"], endpoint["port"])


def replace_file(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        candidate = Path(stream.name)
        try:
            os.chmod(candidate, mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except Exception:
            candidate.unlink(missing_ok=True)
            raise
    try:
        os.replace(candidate, path)
    finally:
        candidate.unlink(missing_ok=True)


def replace_file_from_path(dst, src, mode):
    with tempfile.NamedTemporaryFile(dir=dst.parent, delete=False) as stream:
        candidate = Path(stream.name)
        try:
            os.chmod(candidate, mode)
            with open(src, "rb") as source:
                shutil.copyfileobj(source, stream, 256 << 10)
            stream.flush()
            os.fsync(stream.fileno())
        except Exception:
            candidate.unlink(missing_ok=True)
            raise
    try:
        os.replace(candidate, dst)
    finally:
        candidate.unlink(missing_ok=True)


def recovery_dir():
    return ROOT.parent / ("." + ROOT.name + ".pending")


def sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def change_files(kind):
    if kind == "rotate-cert":
        return [ROOT / "server.crt", ROOT / "server.key"]
    if kind == "accounts":
        files = [ROOT / "config.json"]
        if (ROOT / "guests.json").exists():
            files.append(ROOT / "guests.json")
        return files
    if kind == "reinstall":
        return [BIN / "hysteria", BIN / "dnsproxy", ROOT / "config.json",
                SYSTEMD / SERVICE, SYSTEMD / DNS_SERVICE]
    if kind == "install":
        return []
    raise RuntimeError("Unknown recovery transaction.")


def save_change(state):
    replace_private_json(recovery_dir() / "transaction.json", state)
    sync_directory(recovery_dir())


def begin_change(endpoint, kind, active, *, scheduled=False):
    folder = recovery_dir()
    if folder.exists() or folder.is_symlink():
        raise RuntimeError("Recover the pending NetBridge operation first.")
    state = {
        "operationId": secrets.token_hex(8),
        "scheduled": scheduled,
        "phase": "backed_up",
        "startedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "endpoint": endpoint,
        "kind": kind,
        "active": active,
        "created": {},
        "scopes": [],
        "started": False,
        "backups": [],
    }
    tmp = Path(tempfile.mkdtemp(prefix=".nb-prepare-", dir=folder.parent))
    try:
        for i, path in enumerate(change_files(kind)):
            data = path.read_bytes()
            replace_file(tmp / str(i), data, 0o600)
            state["backups"].append([path.stat().st_mode & 0o777, hashlib.sha256(data).hexdigest()])
        replace_private_json(tmp / "transaction.json", state)
        sync_directory(tmp)
        os.rename(tmp, folder)
        sync_directory(folder.parent)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)
    return state


def pending_change():
    folder = recovery_dir()
    if not folder.exists() and not folder.is_symlink():
        return None
    if folder.is_symlink() or not folder.is_dir():
        raise RuntimeError("Invalid recovery directory.")
    marker = folder / "transaction.json"
    for path in (folder, marker):
        if path.is_symlink() or (os.name == "posix" and
                (path.stat().st_uid != os.geteuid() or path.stat().st_mode & 0o077)):
            raise RuntimeError("Unsafe recovery files.")
    return json.loads(marker.read_text())


def complete_change():
    folder = recovery_dir()
    for parent in (ROOT, BIN, SYSTEMD):
        if parent.is_dir():
            sync_directory(parent)
    retired = folder.with_name(".nb-complete-" + secrets.token_hex(16))
    os.rename(folder, retired)
    sync_directory(folder.parent)
    shutil.rmtree(retired)


def rollback_change():
    state = pending_change()
    kind = state["kind"]
    check_managed_paths()
    files = change_files(kind)
    if kind == "install":
        port = state["endpoint"]["port"]
        owned = []
        for path in artifact_paths():
            entry = state["created"].get(str(path))
            if not entry or not path.exists():
                continue
            if path.stat().st_ino != entry[0] or hashlib.sha256(path.read_bytes()).hexdigest() != entry[1]:
                raise RuntimeError("Installed file changed. Recovery data retained for review.")
            owned.append(path)
        if state["started"]:
            for name in (SERVICE, DNS_SERVICE):
                if SYSTEMD / name in owned:
                    command("systemctl", "disable", "--now", name)
        if state.get("ufw"):
            if not find_tool("ufw"):
                raise RuntimeError("UFW unavailable. Recovery data retained.")
            if owns_firewall_rule(port):
                delete_owned_ufw_rule(port, ufw_port_spec(port))
        if state["scopes"]:
            remove_firewalld_port(port, state["scopes"], zone=state["zone"])
        for path in owned:
            path.unlink(missing_ok=True)
        if state["started"]:
            command("systemctl", "daemon-reload")
    else:
        saved = []
        backup_count = len(state.get("backups") or ())
        if kind == "accounts" and backup_count == 2:
            files = [ROOT / "config.json", ROOT / "guests.json"]
        if backup_count != len(files) and not (kind == "accounts" and backup_count == 1):
            raise RuntimeError("Incomplete backup inventory.")
        for i, path in enumerate(files[:backup_count]):
            src = recovery_dir() / str(i)
            mode, digest = state["backups"][i]
            if src.is_symlink() or hashlib.sha256(src.read_bytes()).hexdigest() != digest:
                raise RuntimeError("Invalid rollback backup.")
            saved.append((path, src, mode))
        if kind == "accounts":
            for path, src, mode in saved:
                replace_file_from_path(path, src, mode)
            if backup_count < len(files):
                for extra in files[backup_count:]:
                    extra.unlink(missing_ok=True)
            if state["active"]:
                command("systemctl", "restart", *state["active"])
        else:
            services = (SERVICE, DNS_SERVICE) if kind == "reinstall" else (SERVICE,)
            command("systemctl", "stop", *services)
            for path, src, mode in saved:
                replace_file_from_path(path, src, mode)
            if kind == "reinstall":
                apply_selinux_context((BIN / "hysteria", BIN / "dnsproxy"))
                command("systemctl", "daemon-reload")
            active = [unit for unit in (DNS_SERVICE, SERVICE) if unit in state["active"]]
            if active:
                command("systemctl", "start", *active)
    complete_change()


def recover(request):
    state = pending_change()
    if not state or state["endpoint"] != managed_endpoint(request):
        raise RuntimeError("Recovery endpoint changed. Check the VPS again.")
    rollback_change()
    return discover(request)


def reinstall(request):
    if request.get("confirm") not in REINSTALL_CONFIRMATIONS:
        raise RuntimeError("Explicit confirmation is required to reinstall NetBridge.")
    endpoint = managed_endpoint(request)
    detected = discover(request)
    if detected.get("certificateSha256") != endpoint["certificateSha256"] or detected.get("port") != endpoint["port"]:
        raise RuntimeError("The Self-Hosted installation changed. Check the VPS again.")
    previous = verify_installed(endpoint)
    accounts = previous.get("auth", {}).get("userpass")
    if not isinstance(accounts, dict) or not all(
            isinstance(accounts.get(name), str) and 24 <= len(accounts[name]) <= 128 for name in ("owner", "friend")):
        raise RuntimeError("The existing NetBridge accounts are incomplete.")
    check_systemd_version()
    ip, port = endpoint["ip"], endpoint["port"]
    config = make_config(ip, port, local_ipv4_addresses(), accounts)
    with tempfile.TemporaryDirectory(prefix="netbridge-reinstall-", dir=staging_root()) as directory:
        temp = Path(directory)
        proposed_dir = temp / "proposed"
        proposed_dir.mkdir(mode=0o700)

        executable = proposed_dir / "hysteria"
        executable.write_bytes(downloaded(HYSTERIA, "Hysteria 2"))
        executable.chmod(0o755)
        dns_staged = proposed_dir / "dnsproxy"
        dns_staged.write_bytes(dnsproxy_binary(downloaded(DNSPROXY, "dnsproxy")))
        dns_staged.chmod(0o755)
        candidate = temp / "config.json"
        candidate.write_text(json.dumps({**config, "tls": {
            "cert": str(ROOT / "server.crt"), "key": str(ROOT / "server.key"),
        }}))
        check_policy(executable, candidate)

        config_staged = proposed_dir / "config.json"
        config_staged.write_bytes(json.dumps(config, indent=2).encode())
        proposed = {
            BIN / "hysteria": (executable, 0o755),
            BIN / "dnsproxy": (dns_staged, 0o755),
            ROOT / "config.json": (config_staged, 0o600),
        }
        for name in (SERVICE, DNS_SERVICE):
            unit_staged = proposed_dir / name
            unit_staged.write_bytes(prepare_unit(name, request["units"][name], port).encode())
            proposed[SYSTEMD / name] = (unit_staged, 0o644)

        active = [name for name in (DNS_SERVICE, SERVICE)
                  if command("systemctl", "is-active", "--quiet", name, check=False).returncode == 0]
        begin_change(endpoint, "reinstall", active)
        try:
            command("systemctl", "stop", SERVICE, DNS_SERVICE)
            for path, (src, mode) in proposed.items():
                replace_file_from_path(path, src, mode)
            apply_selinux_context((BIN / "hysteria", BIN / "dnsproxy"))
            command("systemctl", "daemon-reload")
            command("systemctl", "start", SERVICE)
            result = installed_profile(ip, port)
        except Exception:
            rollback_change()
            raise
        complete_change()
        return result


def expiry_units():
    return (b"""# Managed by NetBridge guest expiry
[Unit]
Description=Expire NetBridge guest credentials
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /etc/netbridge-selfhost/guest-expiry.py --expire-guests
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
""", b"""# Managed by NetBridge guest expiry
[Unit]
Description=Check NetBridge guest expiry every minute
[Timer]
OnCalendar=minutely
AccuracySec=5s
Persistent=true
[Install]
WantedBy=timers.target
""")


def ensure_guest_expiry(request):
    # The unexpanded module is sent separately. Never persist an SSH request.
    source = base64.b64decode(request.get("expiryWorker", ""), validate=True)
    if not source or b"__NETBRIDGE_" + b"REQUEST__" not in source:
        raise RuntimeError("Missing credential-free expiry worker.")
    paths = expiry_files()
    contents = (source, *expiry_units())
    for path, data in zip(paths, contents):
        if path.exists() and path.read_bytes() != data:
            if path != paths[0] or not path.read_bytes().startswith(b"# Managed by NetBridge guest expiry\n"):
                raise RuntimeError("Unmanaged file at guest expiry path.")
    replace_file(paths[0], b"# Managed by NetBridge guest expiry\n" + source, 0o600)
    for path, data in zip(paths[1:], contents[1:]):
        if not path.exists():
            replace_file(path, data, 0o644)
    sync_directory(ROOT)
    sync_directory(SYSTEMD)
    command("systemctl", "daemon-reload")
    command("systemctl", "enable", "--now", EXPIRY_TIMER)
    command("systemctl", "is-active", "--quiet", EXPIRY_TIMER)


def remove_guest_expiry():
    paths = expiry_files()
    for path in paths:
        if path.exists() and not path.read_bytes().startswith(b"# Managed by NetBridge guest expiry\n"):
            raise RuntimeError("Unmanaged file at guest expiry path.")
    if paths[2].exists():
        command("systemctl", "disable", "--now", EXPIRY_TIMER)
    for path in paths:
        path.unlink(missing_ok=True)


def expire_local_guests():
    check_managed_paths()
    if (ROOT / "removal.json").exists():
        return
    state = pending_change()
    if state:
        if state.get("kind") != "accounts" or not state.get("scheduled"):
            raise RuntimeError("An operator transaction needs recovery.")
        rollback_change()
    now = datetime.now(timezone.utc)
    if not any((exp := parse_iso_utc(info.get("expiresAt"))) and exp <= now
               for info in load_guests_meta().values()):
        return
    ip = (ROOT / "public-ip").read_text().strip()
    config = json.loads((ROOT / "config.json").read_text())
    port = int(config["listen"].rsplit(":", 1)[1])
    revoke_friend({"action": "prune-expired", "ip": ip, "port": port,
                   "certificateSha256": hashlib.sha256((ROOT / "server.crt").read_bytes()).hexdigest()},
                  scheduled=True)


def load_guests_meta():
    path = ROOT / "guests.json"
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or any(
            not name.startswith("guest-") or not isinstance(info, dict) or
            (info.get("expiresAt") and parse_iso_utc(info["expiresAt"]) is None)
            for name, info in data.items()):
        raise RuntimeError("Invalid NetBridge guest metadata. Restore the private backup.")
    return data


def parse_iso_utc(raw):
    if not isinstance(raw, str) or not raw:
        return None
    try:
        text = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def prune_expired_guests(accounts, guests_meta, now=None):
    now = now or datetime.now(timezone.utc)
    removed = []
    for name in list(guests_meta.keys()):
        if not name.startswith("guest-"):
            continue
        meta = guests_meta.get(name)
        if not isinstance(meta, dict):
            continue
        exp = parse_iso_utc(meta.get("expiresAt", ""))
        if exp is not None and now >= exp:
            guests_meta.pop(name, None)
            if name in accounts:
                del accounts[name]
            removed.append(name)
    for name in list(guests_meta.keys()):
        if name not in accounts:
            guests_meta.pop(name, None)
    return removed


def list_guests(request):
    endpoint = managed_endpoint(request)
    if (ROOT / "removal.json").exists():
        raise RuntimeError("Finish removing the current NetBridge installation first.")
    previous = verify_installed(endpoint)
    accounts = previous.get("auth", {}).get("userpass") or {}
    meta = load_guests_meta()
    now = datetime.now(timezone.utc)
    entries = []
    for name in sorted(accounts.keys()):
        if not name.startswith("guest-"):
            continue
        info = meta.get(name) if isinstance(meta.get(name), dict) else {}
        exp_str = info.get("expiresAt", "") if isinstance(info.get("expiresAt", ""), str) else ""
        exp_dt = parse_iso_utc(exp_str)
        entries.append({
            "guest": name[len("guest-"):],
            "createdAt": info.get("createdAt", ""),
            "expiresAt": exp_str,
            "expired": bool(exp_dt is not None and now >= exp_dt),
            "maxUpMbps": info.get("maxUpMbps", 0),
            "maxDownMbps": info.get("maxDownMbps", 0),
        })
    return {"guests": entries}


def revoke_friend(request, *, scheduled=False):
    endpoint = managed_endpoint(request)
    if (ROOT / "removal.json").exists():
        raise RuntimeError("Finish removing the current NetBridge installation first.")
    previous = verify_installed(endpoint)
    accounts = previous.get("auth", {}).get("userpass")
    if not isinstance(accounts, dict) or not isinstance(accounts.get("owner"), str) or not isinstance(accounts.get("friend"), str):
        raise RuntimeError("The existing NetBridge accounts are incomplete.")
    replacement = json.loads(json.dumps(previous))
    changes = replacement["auth"]["userpass"]
    guests_meta = load_guests_meta()
    now = datetime.now(timezone.utc)
    pruned = prune_expired_guests(changes, guests_meta, now)
    action = request.get("action", "revoke")
    expires_at = ""
    if action == "prune-expired":
        if not pruned:
            return {"pruned": []}
    elif action in ("issue", "drop"):
        identity = request.get("guest", "")
        if not isinstance(identity, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,30}", identity):
            raise RuntimeError("Invalid guest identifier.")
        name = "guest-" + identity
        if action == "issue":
            if name in changes or len(changes) >= 66:
                raise RuntimeError("Guest already exists or limit reached. Revoke the old credential first.")
            raw_days = request.get("expiresDays", 30)
            if type(raw_days) is not int or raw_days < 0 or raw_days > 365:
                raise RuntimeError("Guest expiration must be between 0 and 365 days.")
            max_up = request.get("maxUpMbps", 0)
            max_down = request.get("maxDownMbps", 0)
            if (type(max_up) is not int or max_up < 0 or max_up > 100000 or
                    type(max_down) is not int or max_down < 0 or max_down > 100000):
                raise RuntimeError("Invalid guest bandwidth limit.")
            changes[name] = secrets.token_urlsafe(27)
            if raw_days > 0:
                ensure_guest_expiry(request)
                expires_at = (now + timedelta(days=raw_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
            guests_meta[name] = {
                "createdAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "expiresAt": expires_at,
                "maxUpMbps": max_up,
                "maxDownMbps": max_down,
            }
        elif name in changes or name in pruned:
            changes.pop(name, None)
            guests_meta.pop(name, None)
        else:
            raise RuntimeError("Guest not found.")
    else:
        changes["friend"] = secrets.token_urlsafe(27)
    config_path = ROOT / "config.json"
    guests_path = ROOT / "guests.json"
    was_active = True
    if scheduled:
        status = command("systemctl", "is-active", SERVICE, check=False)
        if status.returncode != 0 and status.stdout.strip() not in ("inactive", "failed"):
            raise RuntimeError("Cannot establish NetBridge service state.")
        was_active = status.returncode == 0
    state = begin_change(endpoint, "accounts", [SERVICE] if was_active else [], scheduled=scheduled)
    try:
        state["phase"] = "applying"
        save_change(state)
        replace_private_json(config_path, replacement)
        if guests_meta or guests_path.exists():
            replace_private_json(guests_path, guests_meta)
        sync_directory(ROOT)
        state["phase"] = "activating"
        save_change(state)
        if was_active:
            command("systemctl", "restart", SERVICE)
    except Exception:
        rollback_change()
        raise
    # Once Hysteria has restarted with the revoked guest password, never roll back
    # to the revoked credential if readiness probing is slow.
    complete_change()
    if action == "prune-expired":
        if was_active:
            wait_ready(endpoint["port"])
        return {"pruned": pruned}
    result = installed_profile(endpoint["ip"], endpoint["port"])
    if action == "issue":
        result["friend"]["password"] = name + ":" + changes[name]
        if expires_at:
            result["expiresAt"] = expires_at
    if pruned:
        result["prunedGuests"] = pruned
    return result


def rotate_cert(request):
    endpoint = managed_endpoint(request)
    if (ROOT / "removal.json").exists():
        raise RuntimeError("Finish removing the current NetBridge installation first.")
    previous_cfg = verify_installed(endpoint)
    ip, port = endpoint["ip"], endpoint["port"]
    cert_path, key_path = ROOT / "server.crt", ROOT / "server.key"
    with tempfile.TemporaryDirectory(prefix="netbridge-cert-", dir=staging_root()) as directory:
        temp = Path(directory)
        new_cert, new_key = temp / "server.crt", temp / "server.key"
        generate_certificate(ip, new_cert, new_key)
        candidate = temp / "config.json"
        candidate.write_text(json.dumps({**previous_cfg, "tls": {"cert": str(new_cert), "key": str(new_key)}}))
        check_policy(BIN / "hysteria", candidate)
        new_cert_bytes, new_key_bytes = new_cert.read_bytes(), new_key.read_bytes()
    state = begin_change(endpoint, "rotate-cert", [SERVICE])
    try:
        state["phase"] = "applying"
        save_change(state)
        # Stop relay before swapping the cert/key pair so systemd Restart=on-failure
        # can never observe a mismatched intermediate certificate and private key.
        command("systemctl", "stop", SERVICE)
        replace_file(cert_path, new_cert_bytes, 0o600)
        replace_file(key_path, new_key_bytes, 0o600)
        sync_directory(ROOT)
        state["phase"] = "activating"
        save_change(state)
        command("systemctl", "start", SERVICE)
        result = installed_profile(ip, port)
    except Exception:
        rollback_change()
        raise
    complete_change()
    return result


def ufw_added_lines():
    if not find_tool("ufw"):
        return []
    return command("ufw", "show", "added").stdout.splitlines()


def _safe_shlex_split(text):
    try:
        return shlex.split(text)
    except ValueError:
        return []


def ufw_has_port_rule(port, proto="udp"):
    for line in ufw_added_lines():
        if not line.strip().startswith("ufw "):
            continue
        words = _safe_shlex_split(line.lower().split(" comment ", 1)[0])
        if len(words) < 3 or words[0] != "ufw" or words[1] != "allow":
            continue
        if "out" in words or "on" in words:
            continue
        # Only count unrestricted inbound IPv4/any allow rules so IP-scoped
        # or deny/reject rules never prevent opening the port.
        restricted = False
        for i, tok in enumerate(words):
            if tok in ("from", "to"):
                if i + 1 >= len(words) or words[i + 1] not in ("any", "0.0.0.0/0"):
                    restricted = True
                    break
        if restricted:
            continue
        if f"{port}/{proto}" in words:
            return True
        pairs = set(zip(words, words[1:]))
        if ("proto", proto) in pairs and ("port", str(port)) in pairs:
            return True
    return False


def owns_firewall_rule(port, proto="udp"):
    if not find_tool("ufw"):
        return False
    marker = f"NetBridge Self-Hosted {port}" if proto == "udp" else f"NetBridge SNI {port}"
    for line in ufw_added_lines():
        stripped = line.strip()
        if not stripped.endswith((f"'{marker}'", f'"{marker}"')):
            continue
        if stripped.startswith(f"ufw allow {port}/{proto} comment "):
            return True
        words = _safe_shlex_split(stripped)
        pairs = set(zip(words, words[1:]))
        if words[:2] == ["ufw", "allow"] and ("port", str(port)) in pairs and ("proto", proto) in pairs:
            return True
    return False


def ufw_port_spec(port, proto="udp"):
    return ["allow", "proto", proto, "from", "any", "to", "0.0.0.0/0", "port", str(port)]


def delete_owned_ufw_rule(port, rule_spec=None, *, check=True):
    scoped = ufw_port_spec(port)
    legacy = ["allow", f"{port}/udp"]
    if rule_spec is None:
        # Older installations do not always have a marker. Only delete the
        # short rule if its exact marker is also present in UFW.
        expected = ["ufw", *legacy, "comment", f"NetBridge Self-Hosted {port}"]
        rule_spec = legacy if any(_safe_shlex_split(line) == expected for line in ufw_added_lines()
                                  if line.strip().startswith("ufw allow ")) else scoped
    elif rule_spec not in (scoped, legacy):
        raise RuntimeError("Unrecognized NetBridge UFW rule. Check its ownership before retrying.")
    command("ufw", "--force", "delete", *rule_spec, check=check)


def firewalld_running():
    if not find_tool("firewall-cmd"):
        return False
    result = command("firewall-cmd", "--state", check=False)
    return result.returncode == 0 and result.stdout.strip() == "running"


def firewalld_interface_zone():
    if not find_tool("ip") or not find_tool("firewall-cmd"):
        return ""
    route = command("ip", "-j", "-4", "route", "get", "1.1.1.1", check=False)
    if route.returncode != 0:
        return ""
    try:
        entries = json.loads(route.stdout)
        dev = entries[0].get("dev", "") if entries else ""
    except (ValueError, IndexError, KeyError, TypeError):
        return ""
    if not dev:
        return ""
    res = command("firewall-cmd", f"--get-zone-of-interface={dev}", check=False)
    if res.returncode == 0:
        zone = res.stdout.strip()
        if zone and zone != "no zone":
            return zone
    return ""


def open_firewalld_port(port, added_scopes, zone="", before_add=None, proto="udp"):
    zone_opts = (f"--zone={zone}",) if zone else ()
    for scope in ("permanent", "runtime"):
        options = (*zone_opts, "--permanent") if scope == "permanent" else zone_opts
        current = command("firewall-cmd", *options, f"--query-port={port}/{proto}", check=False)
        if current.returncode == 0:
            continue
        if current.returncode != 1:
            raise RuntimeError(f"Could not check the {scope} firewalld rule for {proto}/{port}.")
        if before_add:
            before_add(scope)
        command("firewall-cmd", *options, f"--add-port={port}/{proto}")
        added_scopes.append(scope)


def remove_firewalld_port(port, scopes, *, zone="", check=True, offline=False, proto="udp"):
    zone_opts = (f"--zone={zone}",) if zone else ()
    for scope in reversed(scopes):
        if offline:
            if scope != "permanent":
                continue
            current = command("firewall-offline-cmd", *zone_opts, f"--query-port={port}/{proto}", check=False)
            if current.returncode != 1:
                command("firewall-offline-cmd", *zone_opts, f"--remove-port={port}/{proto}", check=check)
            continue
        options = (*zone_opts, "--permanent") if scope == "permanent" else zone_opts
        current = command("firewall-cmd", *options, f"--query-port={port}/{proto}", check=False)
        if current.returncode != 1:
            command("firewall-cmd", *options, f"--remove-port={port}/{proto}", check=check)


# Recognize drop-ins from older releases only. New deployments leave host
# TCP defaults, queue disciplines and log retention under operator control.
def _owned_sysctl_lines():
    owned = {f"{key} = {target}" for key, target in SYSCTL_MIN_INT_TARGETS}
    owned.update(f"{key} = {target}" for key, target in SYSCTL_FIXED_TARGETS)
    owned.update(f"net.core.{name} = {LEGACY_UDP_BUFFER_BYTES}" for name in ("rmem_max", "wmem_max"))
    return owned


def remove_managed_sysctl():
    if not SYSCTL_CONF.is_file() or SYSCTL_CONF.is_symlink():
        return
    try:
        lines = SYSCTL_CONF.read_text(encoding="utf-8").splitlines()
        owned = _owned_sysctl_lines()
        if len(lines) > 1 and lines[0] == SYSCTL_MARKER and set(lines[1:]) <= owned:
            SYSCTL_CONF.unlink(missing_ok=True)
    except (OSError, UnicodeError):
        pass


def remove_managed_journald():
    if not JOURNALD_CONF.is_file() or JOURNALD_CONF.is_symlink():
        return
    try:
        if JOURNALD_CONF.read_text(encoding="utf-8") == JOURNALD_CONTENT:
            JOURNALD_CONF.unlink(missing_ok=True)
    except (OSError, UnicodeError):
        pass


def wait_sni(port):
    ip = (ROOT / "public-ip").read_text().strip()
    tls = ssl.create_default_context(cafile=str(ROOT / "server.crt"))
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    account = json.loads((ROOT / "config.json").read_text())["auth"]["userpass"]["owner"]
    token = hmac.new(account.encode(), b"NetBridge/SNI/v1/owner", hashlib.sha256).hexdigest()
    auth = base64.b64encode(f"owner:{token}".encode())
    for _ in range(25):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as conn:
                with tls.wrap_socket(conn, server_hostname=ip) as channel:
                    channel.sendall(b"CONNECT sni.invalid:443 HTTP/1.1\r\nHost: sni.invalid:443\r\n"
                                    b"Proxy-Authorization: Basic " + auth + b"\r\n\r\n")
                    response = b""
                    while b"\r\n\r\n" not in response and len(response) < 4096:
                        part = channel.recv(4096)
                        if not part:
                            break
                        response += part
                    if response.startswith(b"HTTP/1.1 200 ") and b"\r\nNetBridge-SNI: 1\r\n" in response:
                        return
        except OSError:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"SNI relay did not authenticate on TCP/{port}.")


def remove_sni(port):
    marker = ROOT / "sni-state.json"
    if not marker.exists():
        return
    state = json.loads(marker.read_text())
    if state.get("port") != port:
        raise RuntimeError("The SNI listener does not match this installation.")
    unit = SYSTEMD / SNI_SERVICE
    if unit.exists():
        command("systemctl", "disable", "--now", SNI_SERVICE)
    if state.get("ufw"):
        if not find_tool("ufw"):
            raise RuntimeError("Restore ufw to remove the NetBridge SNI rule.")
        if owns_firewall_rule(port, "tcp"):
            command("ufw", "--force", "delete", *ufw_port_spec(port, "tcp"))
    if state.get("scopes"):
        offline = not firewalld_running()
        if offline and not find_tool("firewall-offline-cmd"):
            raise RuntimeError("Restore firewalld to remove the NetBridge SNI rule.")
        remove_firewalld_port(port, state["scopes"], zone=state["zone"], offline=offline, proto="tcp")
    unit.unlink(missing_ok=True)
    (BIN / "sni").unlink(missing_ok=True)
    command("systemctl", "daemon-reload")
    marker.unlink()


def open_sni_firewall(request, marker, state):
    port = state["port"]
    if request.get("openFirewall") is True:
        if find_tool("ufw") and "Status: active" in command("ufw", "status").stdout:
            if not ufw_has_port_rule(port, "tcp"):
                state["ufw"] = True
                replace_private_json(marker, state)
                command("ufw", *ufw_port_spec(port, "tcp"), "comment", f"NetBridge SNI {port}")
        elif firewalld_running():
            state.setdefault("zone", firewalld_interface_zone())

            def remember(scope):
                if scope not in state["scopes"]:
                    state["scopes"].append(scope)
                replace_private_json(marker, state)

            open_firewalld_port(port, [], zone=state["zone"], before_add=remember, proto="tcp")


def install_sni(request):
    """Optional independent add-on. Never stop Hysteria or replace existing credentials."""
    endpoint = discover(request)
    port = endpoint.get("port")
    if endpoint["kind"] != "managed" or port != request["port"]:
        raise RuntimeError("SNI requires a managed Self-Hosted installation.")
    verify_installed(endpoint)
    marker, binary, unit = ROOT / "sni-state.json", BIN / "sni", SYSTEMD / SNI_SERVICE
    payload = base64.b64decode(request["sniPayload"], validate=True)
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
        data = stream.read((24 << 20) + 1)
    if len(data) > 24 << 20 or not data.startswith(b"\x7fELF") or hashlib.sha256(data).hexdigest() != request["sniHash"]:
        raise RuntimeError("SNI executable was damaged in transit.")
    service = prepare_unit(SNI_SERVICE, request["units"][SNI_SERVICE], port).encode()
    if marker.is_file():
        state = json.loads(marker.read_text())
        if state.get("phase") == "ready":
            if state.get("port") != port or binary.read_bytes() != data or unit.read_bytes() != service:
                raise RuntimeError("Remove the previous SNI add-on before installing a different version.")
            wait_sni(port)
            open_sni_firewall(request, marker, state)
            return
        remove_sni(port)
    if binary.exists() or unit.exists() or command("systemctl", "cat", SNI_SERVICE, check=False).returncode == 0:
        raise RuntimeError("Unmanaged SNI files or service already exist.")
    confirm_port("0.0.0.0", port, socket.SOCK_STREAM)
    state = {"phase": "installing", "port": port, "scopes": [], "ufw": False}
    replace_private_json(marker, state)
    try:
        replace_file(binary, data, 0o755)
        apply_selinux_context((binary,))
        replace_file(unit, service, 0o644)
        command("systemctl", "daemon-reload")
        command("systemctl", "enable", "--now", SNI_SERVICE)
        wait_sni(port)
        command("systemctl", "is-active", "--quiet", SNI_SERVICE)
        open_sni_firewall(request, marker, state)
        state["phase"] = "ready"
        replace_private_json(marker, state)
        sync_directory(ROOT)
    except Exception:
        remove_sni(port)
        raise


def remove_selfhost(request):
    endpoint = managed_endpoint(request)
    marker = ROOT / "removal.json"
    firewalld_marker = ROOT / "firewalld-port"
    ufw_marker = ROOT / "ufw-rule"
    settings = [ROOT / name for name in MANAGED_ROOT_FILES]
    executables = [BIN / name for name in MANAGED_BIN_FILES]
    units = [SYSTEMD / name for name in (SERVICE, DNS_SERVICE)]
    if not any(path.exists() for path in (*settings, *executables, *units, marker)):
        return {"removed": True}
    if marker.is_file():
        removal = json.loads(marker.read_text())
        if removal["endpoint"] != endpoint:
            raise RuntimeError("A different removal operation is pending.")
    else:
        complete = all(p.is_file() for p in managed_files())
        if complete:
            verify_installed(endpoint)
        elif all((ROOT / name).is_file() for name in ("server.crt", "config.json", "public-ip")):
            config = json.loads((ROOT / "config.json").read_text())
            if ((ROOT / "public-ip").read_text().strip() != endpoint["ip"] or
                    config.get("listen") != f'0.0.0.0:{endpoint["port"]}' or
                    hashlib.sha256((ROOT / "server.crt").read_bytes()).hexdigest() != endpoint["certificateSha256"]):
                raise RuntimeError("This VPS instance does not match the saved NetBridge profile.")
        else:
            raise RuntimeError("The installation is incomplete. Restore the configuration, certificate and public IP before removal.")
        scopes = []
        zone = ""
        if firewalld_marker.is_file():
            saved = json.loads(firewalld_marker.read_text())
            if saved == endpoint["port"]:  # Installed by an earlier release.
                scopes = ["permanent", "runtime"]
            elif isinstance(saved, dict) and saved.get("port") == endpoint["port"]:
                scopes = [scope for scope in ("permanent", "runtime") if scope in saved.get("scopes", ())]
                zone = saved.get("zone", "") if isinstance(saved.get("zone"), str) else ""
        ufw_spec = None
        if ufw_marker.is_file():
            try:
                ufw_spec = json.loads(ufw_marker.read_text())
            except ValueError as exc:
                raise RuntimeError("Invalid NetBridge UFW rule marker.") from exc
        removal = {
            "endpoint": endpoint,
            "firewall": owns_firewall_rule(endpoint["port"]),
            "ufwSpec": ufw_spec,
            "firewalld": scopes,
            "firewalldZone": zone,
        }
        if ROOT.is_dir():
            replace_private_json(marker, removal)

    remove_sni(endpoint["port"])
    remove_guest_expiry()
    if (SYSTEMD / SERVICE).exists():
        command("systemctl", "disable", "--now", SERVICE)
    if (SYSTEMD / DNS_SERVICE).exists():
        command("systemctl", "disable", "--now", DNS_SERVICE)
    port = endpoint["port"]
    if removal.get("firewall") and owns_firewall_rule(port):
        delete_owned_ufw_rule(port, removal.get("ufwSpec"))
    if scopes := removal.get("firewalld"):
        zone = removal.get("firewalldZone", "")
        scope_list = ["permanent", "runtime"] if scopes is True else scopes
        if firewalld_running():
            remove_firewalld_port(port, scope_list, zone=zone)
        elif find_tool("firewall-offline-cmd"):
            remove_firewalld_port(port, scope_list, zone=zone, offline=True)
        else:
            raise RuntimeError(f"Start firewalld to remove the NetBridge rule for UDP/{port}, then retry removal.")
    for path in (*settings, *executables, *units):
        path.unlink(missing_ok=True)
    remove_managed_sysctl()
    remove_managed_journald()
    command("systemctl", "daemon-reload")
    marker.unlink(missing_ok=True)
    for folder in (ROOT, BIN):
        if folder.is_dir() and not any(folder.iterdir()):
            folder.rmdir()
    return {"removed": True}


def local_ipv4_addresses():
    return {
        str(ipaddress.IPv4Address(addr["local"]))
        for item in json.loads(command("ip", "-j", "-4", "address").stdout)
        for addr in item.get("addr_info", ())
        if "local" in addr
    }


def require_root():
    if os.geteuid() != 0:
        raise RuntimeError("Root or passwordless sudo is required.")


def install(request):
    ip = parse_public_ipv4(request.get("ip"))
    port = request.get("port")
    if not is_valid_port(port):
        raise RuntimeError("A public IPv4 address and a UDP port from 1 to 65535 are required.")
    if port == DNS_PORT:
        raise RuntimeError(f"UDP/{DNS_PORT} is reserved for the local DNS service.")
    require_root()
    if platform.machine() != "x86_64":
        raise RuntimeError("The installer supports Linux x86_64 with systemd.")
    for utility in ("systemctl", "openssl", "ss", "ip"):
        if not find_tool(utility):
            raise RuntimeError(f"The VPS is missing {utility}.")
    check_systemd_version()

    check_managed_paths()
    if (ROOT / "removal.json").exists():
        raise RuntimeError("Finish removing the current NetBridge installation first.")
    if any_managed_artifact():
        raise RuntimeError("A Self-Hosted installation already exists. Check the VPS and choose how to proceed.")
    confirm_port("0.0.0.0", port, socket.SOCK_DGRAM)
    confirm_port("127.0.0.1", DNS_PORT, socket.SOCK_DGRAM)
    confirm_port("127.0.0.1", DNS_PORT, socket.SOCK_STREAM)
    local_ips = local_ipv4_addresses()
    accounts = {name: secrets.token_urlsafe(27) for name in ("owner", "friend")}
    config = make_config(ip, port, local_ips, accounts)
    manage_firewall = request.get("openFirewall") is True
    ufw_status = command("ufw", "status", check=False) if manage_firewall and find_tool("ufw") else None
    ufw = bool(ufw_status and ufw_status.returncode == 0 and "Status: active" in ufw_status.stdout)
    use_firewalld = manage_firewall and (not ufw) and firewalld_running()
    firewalld_zone = firewalld_interface_zone() if use_firewalld else ""
    with tempfile.TemporaryDirectory(prefix="netbridge-selfhost-", dir=staging_root()) as directory:
        temp = Path(directory)
        executable = temp / "hysteria"
        executable.write_bytes(downloaded(HYSTERIA, "Hysteria 2"))
        executable.chmod(0o755)
        dns_executable = temp / "dnsproxy"
        dns_executable.write_bytes(dnsproxy_binary(downloaded(DNSPROXY, "dnsproxy")))
        dns_executable.chmod(0o755)
        cert, key = temp / "server.crt", temp / "server.key"
        generate_certificate(ip, cert, key)
        candidate = temp / "config.json"
        candidate.write_text(json.dumps({**config, "tls": {"cert": str(cert), "key": str(key)}}))
        check_policy(executable, candidate)

        added_firewalld = []
        endpoint = {"ip": ip, "port": port, "certificateSha256": hashlib.sha256(cert.read_bytes()).hexdigest()}
        state = begin_change(endpoint, "install", [])

        def place(path, data, mode):
            # Record ownership before publishing a fully written file, without
            # ever overwriting an existing file in a fresh installation.
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
                candidate = Path(stream.name)
                try:
                    os.chmod(candidate, mode)
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                    state["created"][str(path)] = [candidate.stat().st_ino, hashlib.sha256(data).hexdigest()]
                    save_change(state)
                    os.link(candidate, path)
                    sync_directory(path.parent)
                finally:
                    stream.close()
                    candidate.unlink(missing_ok=True)

        try:
            for path, mode in ((ROOT, 0o700), (BIN, 0o755)):
                if not path.exists():
                    path.mkdir(mode=mode)
            for name in ("hysteria", "dnsproxy"):
                place(BIN / name, (temp / name).read_bytes(), 0o755)
            apply_selinux_context((BIN / "hysteria", BIN / "dnsproxy"))
            for name in ("server.crt", "server.key"):
                place(ROOT / name, (temp / name).read_bytes(), 0o600)
            place(ROOT / "config.json", json.dumps(config, indent=2).encode(), 0o600)
            place(ROOT / "public-ip", ip.encode(), 0o600)
            for name in (SERVICE, DNS_SERVICE):
                unit_text = prepare_unit(name, request["units"][name], port)
                place(SYSTEMD / name, unit_text.encode(), 0o644)
            if ufw and not ufw_has_port_rule(port):
                comment = f"NetBridge Self-Hosted {port}"
                spec = ufw_port_spec(port)
                state["ufw"] = True
                save_change(state)
                result = command("ufw", *spec, "comment", comment)
                if "Skipping adding existing rule" not in result.stdout:
                    place(ROOT / "ufw-rule", json.dumps(spec).encode(), 0o600)
            elif use_firewalld:
                def remember_scope(scope):
                    state["zone"] = firewalld_zone
                    state["scopes"].append(scope)
                    save_change(state)
                open_firewalld_port(port, added_firewalld, zone=firewalld_zone, before_add=remember_scope)
                if added_firewalld:
                    marker_data = {"port": port, "scopes": added_firewalld}
                    if firewalld_zone:
                        marker_data["zone"] = firewalld_zone
                    place(ROOT / "firewalld-port", json.dumps(marker_data).encode(), 0o600)
            state["started"] = True
            save_change(state)
            command("systemctl", "daemon-reload")
            command("systemctl", "enable", "--now", SERVICE)
            result = {**installed_profile(ip, port), "manualFirewall": not (ufw or use_firewalld)}
        except Exception:
            rollback_change()
            raise
        complete_change()
        return result


def main():
    import fcntl

    if hasattr(signal, "SIGHUP"):
        # Survive an SSH disconnect while committing or rolling back a server transaction.
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    require_root()
    if sys.argv[1:] == ["--expire-guests"]:
        with open(LOCK_PATH, "a", encoding="ascii") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            expire_local_guests()
        return
    request = json.loads(base64.b64decode("__NETBRIDGE_REQUEST__"))
    os.umask(0o022)
    with open(LOCK_PATH, "a", encoding="ascii") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if pending_change() and request.get("action") not in ("discover", "recover"):
            raise RuntimeError("Recover the pending NetBridge operation first.")
        operation = {
            "recover": recover,
            "discover": discover,
            "attach": attach,
            "install": install,
            "reinstall": reinstall,
            "revoke": revoke_friend,
            "issue": revoke_friend,
            "drop": revoke_friend,
            "list-guests": list_guests,
            "prune-expired": revoke_friend,
            "rotate-cert": rotate_cert,
            "remove": remove_selfhost,
        }.get(request.get("action", "install"))
        if operation is None:
            raise RuntimeError("Unknown NetBridge operation.")
        result = operation(request)
        if request.get("sniPayload") and request.get("action") in ("install", "attach", "reinstall"):
            try:
                install_sni(request)
            except Exception:
                # The primary transaction is already committed and must remain usable.
                result["sniFailed"] = True
        payload = json.dumps(result)
        print(f"{JSON_BEGIN}\n{payload}\n{JSON_END}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(str(error), file=sys.stderr, flush=True)
        sys.exit(1)
