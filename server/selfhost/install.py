# SPDX-License-Identifier: GPL-3.0-or-later

import base64
from datetime import datetime, timezone
import hashlib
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
MANAGED_ROOT_FILES = ("config.json", "server.crt", "server.key", "public-ip", "firewalld-port", "ufw-rule")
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
    if find_tool("semanage") and find_tool("restorecon"):
        pattern = f"{BIN}(/.*)?"
        res = command("semanage", "fcontext", "-a", "-t", "bin_t", pattern, check=False)
        if res.returncode != 0:
            command("semanage", "fcontext", "-m", "-t", "bin_t", pattern, check=False)
        res = command("restorecon", "-RF", str(BIN), check=False)
        if res.returncode == 0:
            return
    if find_tool("chcon"):
        for path in paths:
            command("chcon", "-t", "bin_t", str(path), check=False)


def remove_selinux_context():
    if not find_tool("selinuxenabled"):
        return
    if command("selinuxenabled", check=False).returncode != 0:
        return
    if find_tool("semanage"):
        command("semanage", "fcontext", "-d", f"{BIN}(/.*)?", check=False)


def prepare_unit(name, content, port):
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    if name != SERVICE or port < 1024:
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
        "outbounds": [{"name": "public-v4", "type": "direct", "direct": {"mode": "4", "fastOpen": True}}],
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


def artifact_paths():
    return (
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
        backup_dir = temp / "backup"
        proposed_dir.mkdir(mode=0o700)
        backup_dir.mkdir(mode=0o700)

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

        backup = {}
        for idx, path in enumerate(proposed):
            bpath = backup_dir / f"{idx}-{path.name}"
            shutil.copyfile(path, bpath)
            backup[path] = (bpath, path.stat().st_mode & 0o777)

        active = [name for name in (DNS_SERVICE, SERVICE)
                  if command("systemctl", "is-active", "--quiet", name, check=False).returncode == 0]
        changed = []
        added_sysctl = {}
        added_journald = False
        try:
            command("systemctl", "stop", SERVICE, DNS_SERVICE)
            for path, (src, mode) in proposed.items():
                replace_file_from_path(path, src, mode)
                changed.append(path)
            apply_selinux_context((BIN / "hysteria", BIN / "dnsproxy"))
            added_sysctl = configure_udp_buffers()
            added_journald = configure_journald_limits()
            command("systemctl", "daemon-reload")
            command("systemctl", "start", SERVICE)
            return installed_profile(ip, port)
        except Exception as error:
            try:
                if added_sysctl:
                    rollback_udp_buffers(added_sysctl)
                if added_journald:
                    remove_managed_journald()
                command("systemctl", "stop", SERVICE, DNS_SERVICE)
                for path in reversed(changed):
                    src, mode = backup[path]
                    replace_file_from_path(path, src, mode)
                apply_selinux_context((BIN / "hysteria", BIN / "dnsproxy"))
                command("systemctl", "daemon-reload")
                if active:
                    command("systemctl", "start", *active)
            except Exception as rollback:
                raise RuntimeError(f"Reinstall failed ({error}). Restoring the previous installation failed: {rollback}") from error
            raise


def revoke_friend(request):
    endpoint = managed_endpoint(request)
    if (ROOT / "removal.json").exists():
        raise RuntimeError("Finish removing the current NetBridge installation first.")
    previous = verify_installed(endpoint)
    accounts = previous.get("auth", {}).get("userpass")
    if not isinstance(accounts, dict) or not isinstance(accounts.get("owner"), str) or not isinstance(accounts.get("friend"), str):
        raise RuntimeError("The existing NetBridge accounts are incomplete.")
    replacement = json.loads(json.dumps(previous))
    replacement["auth"]["userpass"]["friend"] = secrets.token_urlsafe(27)
    config_path = ROOT / "config.json"
    replace_private_json(config_path, replacement)
    try:
        command("systemctl", "restart", SERVICE)
    except Exception:
        replace_private_json(config_path, previous)
        command("systemctl", "restart", SERVICE, check=False)
        raise
    # Once Hysteria has restarted with the revoked guest password, never roll back
    # to the revoked credential if readiness probing is slow.
    return installed_profile(endpoint["ip"], endpoint["port"])


def rotate_cert(request):
    endpoint = managed_endpoint(request)
    if (ROOT / "removal.json").exists():
        raise RuntimeError("Finish removing the current NetBridge installation first.")
    previous_cfg = verify_installed(endpoint)
    ip, port = endpoint["ip"], endpoint["port"]
    cert_path, key_path = ROOT / "server.crt", ROOT / "server.key"
    old_cert, old_key = cert_path.read_bytes(), key_path.read_bytes()
    with tempfile.TemporaryDirectory(prefix="netbridge-cert-", dir=staging_root()) as directory:
        temp = Path(directory)
        new_cert, new_key = temp / "server.crt", temp / "server.key"
        generate_certificate(ip, new_cert, new_key)
        candidate = temp / "config.json"
        candidate.write_text(json.dumps({**previous_cfg, "tls": {"cert": str(new_cert), "key": str(new_key)}}))
        check_policy(BIN / "hysteria", candidate)
        new_cert_bytes, new_key_bytes = new_cert.read_bytes(), new_key.read_bytes()
    try:
        replace_file(cert_path, new_cert_bytes, 0o600)
        replace_file(key_path, new_key_bytes, 0o600)
        command("systemctl", "restart", SERVICE)
        return installed_profile(ip, port)
    except Exception as error:
        try:
            replace_file(cert_path, old_cert, 0o600)
            replace_file(key_path, old_key, 0o600)
            command("systemctl", "restart", SERVICE, check=False)
        except Exception as rollback:
            raise RuntimeError(f"Certificate rotation failed ({error}); rollback failed: {rollback}") from error
        raise


def ufw_added_lines():
    if not find_tool("ufw"):
        return []
    return command("ufw", "show", "added").stdout.splitlines()


def _safe_shlex_split(text):
    try:
        return shlex.split(text)
    except ValueError:
        return []


def ufw_has_port_rule(port):
    for line in ufw_added_lines():
        if not line.strip().startswith("ufw "):
            continue
        words = _safe_shlex_split(line.lower().split(" comment ", 1)[0])
        if len(words) < 3 or words[0] != "ufw" or words[1] != "allow":
            continue
        if "out" in words or "on" in words:
            continue
        # Only count unrestricted inbound IPv4/any allow rules so IP-scoped
        # or deny/reject rules never prevent opening UDP/<port>.
        restricted = False
        for i, tok in enumerate(words):
            if tok in ("from", "to"):
                if i + 1 >= len(words) or words[i + 1] not in ("any", "0.0.0.0/0"):
                    restricted = True
                    break
        if restricted:
            continue
        if f"{port}/udp" in words:
            return True
        pairs = set(zip(words, words[1:]))
        if ("proto", "udp") in pairs and ("port", str(port)) in pairs:
            return True
    return False


def owns_firewall_rule(port):
    if not find_tool("ufw"):
        return False
    marker = f"NetBridge Self-Hosted {port}"
    for line in ufw_added_lines():
        stripped = line.strip()
        if not stripped.endswith((f"'{marker}'", f'"{marker}"')):
            continue
        if stripped.startswith(f"ufw allow {port}/udp comment "):
            return True
        words = _safe_shlex_split(stripped)
        pairs = set(zip(words, words[1:]))
        if words[:2] == ["ufw", "allow"] and ("port", str(port)) in pairs and ("proto", "udp") in pairs:
            return True
    return False


def ufw_port_spec(port):
    return ["allow", "proto", "udp", "from", "any", "to", "0.0.0.0/0", "port", str(port)]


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


def open_firewalld_port(port, added_scopes, zone=""):
    zone_opts = (f"--zone={zone}",) if zone else ()
    for scope in ("permanent", "runtime"):
        options = (*zone_opts, "--permanent") if scope == "permanent" else zone_opts
        current = command("firewall-cmd", *options, f"--query-port={port}/udp", check=False)
        if current.returncode == 0:
            continue
        if current.returncode != 1:
            raise RuntimeError(f"Could not check the {scope} firewalld rule for UDP/{port}.")
        command("firewall-cmd", *options, f"--add-port={port}/udp")
        added_scopes.append(scope)


def remove_firewalld_port(port, scopes, *, zone="", check=True, offline=False):
    zone_opts = (f"--zone={zone}",) if zone else ()
    for scope in reversed(scopes):
        if offline:
            if scope != "permanent":
                continue
            current = command("firewall-offline-cmd", *zone_opts, f"--query-port={port}/udp", check=False)
            if current.returncode != 1:
                command("firewall-offline-cmd", *zone_opts, f"--remove-port={port}/udp", check=check)
            continue
        options = (*zone_opts, "--permanent") if scope == "permanent" else zone_opts
        current = command("firewall-cmd", *options, f"--query-port={port}/udp", check=False)
        if current.returncode != 1:
            command("firewall-cmd", *options, f"--remove-port={port}/udp", check=check)


def _proc_sysctl_path(key):
    return Path("/proc/sys") / Path(*key.split("."))


def _read_proc_sysctl(key):
    try:
        return " ".join(_proc_sysctl_path(key).read_text().strip().split())
    except OSError:
        return None


def _default_route_interface():
    try:
        res = command("ip", "route", "get", "1.1.1.1", check=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if res.returncode != 0:
        return ""
    tokens = res.stdout.split()
    for i, token in enumerate(tokens):
        if token == "dev" and i + 1 < len(tokens):
            return tokens[i + 1]
    return ""


def configure_udp_buffers():
    if not SYSCTL_CONF.parent.is_dir() or SYSCTL_CONF.exists() or SYSCTL_CONF.is_symlink():
        return {}
    previous = {}
    desired = {}
    for key, target in SYSCTL_MIN_INT_TARGETS:
        raw = _read_proc_sysctl(key)
        if raw is None:
            continue
        try:
            size = int(raw)
        except ValueError:
            continue
        if size < target:
            previous[key] = str(size)
            desired[key] = str(target)

    # Enable BBR + fq pacing when supported by the kernel.
    if find_tool("modprobe"):
        for mod in ("tcp_bbr", "sch_fq"):
            try:
                command("modprobe", mod, check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
    avail_cc = _read_proc_sysctl("net.ipv4.tcp_available_congestion_control") or ""
    if "bbr" in avail_cc.split():
        for key, target in (("net.core.default_qdisc", "fq"), ("net.ipv4.tcp_congestion_control", "bbr")):
            cur = _read_proc_sysctl(key)
            if cur is not None and cur != target:
                previous[key] = cur
                desired[key] = target

    for key, target in (
        ("net.ipv4.tcp_mtu_probing", "1"),
        ("net.ipv4.tcp_slow_start_after_idle", "0"),
        ("net.ipv4.tcp_fastopen", "3"),
    ):
        cur = _read_proc_sysctl(key)
        if cur is not None and cur != target:
            previous[key] = cur
            desired[key] = target

    for key, target in (
        ("net.ipv4.tcp_rmem", "4096 131072 16777216"),
        ("net.ipv4.tcp_wmem", "4096 65536 16777216"),
    ):
        cur = _read_proc_sysctl(key)
        if cur is not None:
            parts = cur.split()
            try:
                if len(parts) == 3 and int(parts[2]) < UDP_BUFFER_BYTES:
                    previous[key] = cur
                    desired[key] = target
            except ValueError:
                pass

    if not desired:
        return {}
    content = f"{SYSCTL_MARKER}\n" + "".join(f"{key} = {value}\n" for key, value in desired.items())
    try:
        replace_file(SYSCTL_CONF, content.encode(), 0o644)
    except OSError:
        return {}
    try:
        command("sysctl", "-p", str(SYSCTL_CONF))
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        rollback_udp_buffers(previous)
        return {}
    if desired.get("net.core.default_qdisc") == "fq" and find_tool("tc"):
        iface = _default_route_interface()
        if iface:
            try:
                command("tc", "qdisc", "replace", "dev", iface, "root", "fq", check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
    return previous


def rollback_udp_buffers(previous):
    remove_managed_sysctl()
    for name, value in previous.items():
        key = name if "." in name else f"net.core.{name}"
        try:
            command("sysctl", "-w", f"{key}={value}", check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass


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


def configure_journald_limits():
    if JOURNALD_CONF.exists() or JOURNALD_CONF.is_symlink():
        return False
    parent = JOURNALD_CONF.parent
    if not parent.parent.is_dir():
        return False
    try:
        parent.mkdir(mode=0o755, exist_ok=True)
        replace_file(JOURNALD_CONF, JOURNALD_CONTENT.encode("utf-8"), 0o644)
    except OSError:
        return False
    try:
        command("systemctl", "restart", "systemd-journald", check=False)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return True


def remove_managed_journald():
    if not JOURNALD_CONF.is_file() or JOURNALD_CONF.is_symlink():
        return
    try:
        if JOURNALD_CONF.read_text(encoding="utf-8") == JOURNALD_CONTENT:
            JOURNALD_CONF.unlink(missing_ok=True)
            try:
                command("systemctl", "restart", "systemd-journald", check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
    except (OSError, UnicodeError):
        pass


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
    remove_selinux_context()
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
    ufw_status = command("ufw", "status", check=False) if find_tool("ufw") else None
    ufw = bool(ufw_status and ufw_status.returncode == 0 and "Status: active" in ufw_status.stdout)
    use_firewalld = (not ufw) and firewalld_running()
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

        created = []
        added_ufw_spec = None
        added_firewalld = []
        added_sysctl = {}
        added_journald = False
        touched_systemd = False

        def place(path, data, mode):
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
            created.append(path)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)

        try:
            for path, mode in ((ROOT, 0o700), (BIN, 0o755)):
                if not path.exists():
                    path.mkdir(mode=mode)
                    created.append(path)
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
                result = command("ufw", *spec, "comment", comment)
                if "Skipping adding existing rule" not in result.stdout:
                    added_ufw_spec = spec
                    place(ROOT / "ufw-rule", json.dumps(spec).encode(), 0o600)
            elif use_firewalld:
                open_firewalld_port(port, added_firewalld, zone=firewalld_zone)
                if added_firewalld:
                    marker_data = {"port": port, "scopes": added_firewalld}
                    if firewalld_zone:
                        marker_data["zone"] = firewalld_zone
                    place(ROOT / "firewalld-port", json.dumps(marker_data).encode(), 0o600)
            added_sysctl = configure_udp_buffers()
            added_journald = configure_journald_limits()
            touched_systemd = True
            command("systemctl", "daemon-reload")
            command("systemctl", "enable", "--now", SERVICE)
            return {**installed_profile(ip, port), "manualFirewall": not (ufw or use_firewalld)}
        except Exception:
            if touched_systemd:
                command("systemctl", "disable", "--now", SERVICE, check=False)
                command("systemctl", "disable", "--now", DNS_SERVICE, check=False)
            if added_ufw_spec:
                try:
                    delete_owned_ufw_rule(port, added_ufw_spec, check=False)
                except Exception:
                    pass
            if added_firewalld:
                try:
                    remove_firewalld_port(port, added_firewalld, zone=firewalld_zone, check=False)
                except Exception:
                    pass
            if added_sysctl:
                try:
                    rollback_udp_buffers(added_sysctl)
                except Exception:
                    pass
            if added_journald:
                try:
                    remove_managed_journald()
                except Exception:
                    pass
            for path in reversed(created):
                try:
                    if path.is_dir():
                        if not any(path.iterdir()):
                            path.rmdir()
                    else:
                        path.unlink(missing_ok=True)
                except OSError:
                    pass
            if touched_systemd:
                command("systemctl", "daemon-reload", check=False)
            raise


def main():
    import fcntl

    require_root()
    request = json.loads(base64.b64decode("__NETBRIDGE_REQUEST__"))
    os.umask(0o022)
    with open(LOCK_PATH, "a", encoding="ascii") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        operation = {
            "discover": discover,
            "attach": attach,
            "install": install,
            "reinstall": reinstall,
            "revoke": revoke_friend,
            "rotate-cert": rotate_cert,
            "remove": remove_selfhost,
        }.get(request.get("action", "install"))
        if operation is None:
            raise RuntimeError("Unknown NetBridge operation.")
        payload = json.dumps(operation(request))
        print(f"{JSON_BEGIN}\n{payload}\n{JSON_END}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(str(error), file=sys.stderr, flush=True)
        sys.exit(1)
