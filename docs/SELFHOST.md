# Self-Hosted VPS Deployment Guide

NetBridge includes an automated Self-Hosted deployment workflow (`server/selfhost/install.py`) that configures a clean Linux VPS directly from the Windows desktop app over SSH.

## VPS Prerequisites

- **OS / Architecture:** Linux `x86_64` with `systemd >= 247` (Ubuntu 22.04 LTS+, Ubuntu 24.04 LTS, Debian 11+, Debian 12+, Rocky/AlmaLinux 9+).
- **Installed utilities:** `python3`, `openssl`, `ss` (`iproute2`), `ip` (`iproute2`), `systemctl`.
- **SSH access:** `root` account or a non-root user with passwordless `sudo` (`sudo -n`). Both OpenSSH private key authentication and password / PAM `keyboard-interactive` authentication are supported.
- **Firewall / Network:** One free public UDP port (default `9443`, or any port `1..65535` such as `443`). Remember to allow the chosen UDP port in your cloud provider's security group / firewall panel as well.

## What the Installer Configures

When you deploy from NetBridge (**Get started → Configure your VPS**):

1. **SSH Host-Key Verification:** NetBridge fetches the server's SSH host key SHA-256 fingerprint and pauses for you to confirm it against your VPS console:
   ```bash
   for key in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$key"; done
   ```
2. **Pre-Flight Checks:** Verifies root/`sudo -n`, `x86_64`, `systemd >= 247`, required utilities, and port availability (chosen UDP port + loopback `127.0.0.1:28054` TCP/UDP).
3. **Pinned Downloads with SHA-256 Verification:**
   - Hysteria 2 `v2.14.0` (`hysteria-linux-amd64`) → `/opt/netbridge-selfhost/hysteria`
   - AdGuard `dnsproxy v0.87.1` (`dnsproxy-linux-amd64`, archive & extracted binary SHA-256 pinned) → `/opt/netbridge-selfhost/dnsproxy`
4. **TLS, Masquerade & Credentials:**
   - Generates a self-signed ECDSA P-256 certificate with a neutral random CN (`svc-<hex>.internal`), explicit X.509 serverAuth extensions, and `subjectAltName=IP:<vps-ip>` (valid 5 years) in `/etc/netbridge-selfhost/server.crt` and `server.key` (`0600`).
   - Configures Hysteria 2 `masquerade` (`HTTP 404 Not Found`) so unauthenticated probes do not reveal proxy metadata.
   - Creates two separate random 27-byte URL-safe passwords (`owner` and `friend`) in `/etc/netbridge-selfhost/config.json` (`0600`).
5. **ACL Validation & Staging (`hysteria acl test`):** Stages binaries inside `/opt` (compatible with `noexec` `/tmp`), applies SELinux `bin_t` contexts on RHEL/Rocky/AlmaLinux 9 when SELinux is enabled, and verifies before starting services that loopback DNS (`127.0.0.1:28054/tcp`) is allowed, port 53, outbound SMTP (`25/465/587`), and all private/reserved/self/IPv6-mapped ranges are rejected, and public IPv4 TCP/UDP egress succeeds.
6. **Hardened Systemd Units:**
   - Installs `/etc/systemd/system/netbridge-selfhost.service` and `netbridge-selfhost-dns.service` using `DynamicUser=yes`, `LoadCredential=`, `HYSTERIA_LOG_LEVEL=error`, `HYSTERIA_DISABLE_UPDATE_CHECK=1`, `StandardOutput=null`/`StandardError=null` on `dnsproxy`, `ProtectSystem=strict`, `SystemCallFilter`, `UMask=0077`, `LimitNOFILE=4096+`, and automatically strips `CAP_NET_BIND_SERVICE` when the relay port is `>= 1024`.
   - Uses `/run/credentials/netbridge-selfhost.service/config.json` (avoiding systemd 251+ `%d` specifiers so Ubuntu 22.04 and Debian 11 work out of the box).
7. **Firewall, Network Tuning & Log Limits:**
   - Automatically opens IPv4 `{port}/udp` in `ufw` (without overwriting existing rules or enabling `ufw` if inactive, tagged `NetBridge Self-Hosted <port>`) or the active interface zone in `firewalld` if active, and records ownership so uninstalling removes only rules NetBridge created (with `firewall-offline-cmd` fallback if `firewalld` is stopped).
   - With neither firewall manager active, the client displays a persistent warning banner with the UDP port to allow in the VPS firewall.
   - Applies best-effort high-throughput network tuning in `/etc/sysctl.d/99-netbridge-udp.conf` (`16 MB` `rmem_max`/`wmem_max` & TCP max buffers, `1 MB` `rmem_default`/`wmem_default` for UDP/WebRTC sockets, `netdev_max_backlog=4096`, `fq` + `bbr` when supported by the kernel with live `tc qdisc replace`, `tcp_mtu_probing=1`, `tcp_slow_start_after_idle=0`, `tcp_fastopen=3`), configures Hysteria 2 `fastOpen: true` on `public-v4` and high-throughput QUIC receive windows (`16 MB` stream / `32 MB` connection), configures `dnsproxy` with parallel HTTP/3 DoH (`--upstream-mode=parallel --http3 --ipv6-disabled --cache-min-ttl=60 --cache-optimistic`, Cloudflare `1.1.1.1` + Quad9 unfiltered `9.9.9.10`, fallback `dns10.quad9.net`), and caps `systemd-journald` disk usage (`200M` / `14day`) in `/etc/systemd/journald.conf.d/99-netbridge-limit.conf`. All managed sysctl and journald drop-ins are rolled back on failure and removed cleanly on uninstall without overwriting operator edits.
8. **End-to-End Verification:** NetBridge probes the live UDP relay from Windows using verified binaries staged in an isolated temporary directory before saving encrypted owner credentials via DPAPI.

## Managing an Existing Installation

Updating the desktop from GitHub does not redeploy the VPS. Manage server components separately. Check both units using `systemctl is-active netbridge-selfhost netbridge-selfhost-dns`. The relay requires the local DNS unit. The DNS unit can therefore be active without being enabled independently.

- **Attach from another PC:** Run the Self-Hosted wizard against the same VPS and select **Connect to existing setup**.
- **Reinstall / Upgrade services:** Confirm with `REINSTALL` (or `ПЕРЕУСТАНОВИТЬ`). Binaries and unit files are updated atomically with automatic rollback on failure while preserving existing certificates and owner/guest passwords.
- **Rotate TLS Certificate:** Go to **Settings → Server configuration → Rotate TLS certificate on VPS** (`rotate-cert` action) to generate a fresh 5-year ECDSA P-256 certificate on the VPS and update your local profile (share the updated guest key afterward). NetBridge warns automatically when fewer than 90 days remain.
- **Share Guest Access:** Go to **Settings → Share connection → Generate key** to copy a `netbridge://v1/…` key (excluded from Windows Clipboard History / Cloud Sync) or save a `.netbridge` file.
- **Revoke Guest Key:** Go to **Settings → Share connection → Revoke guest key**, authenticate over SSH, and NetBridge rotates the `friend` password on the VPS immediately without interrupting the owner's credentials.
- **Uninstall from VPS:** Go to **Settings → Server configuration → Remove NetBridge services from VPS** and confirm with `DELETE` (or `УДАЛИТЬ`). Services are stopped/disabled, owned firewall rules and sysctl config are cleaned up, and `/etc/netbridge-selfhost` and `/opt/netbridge-selfhost` are removed without touching other services on the VPS.

## Coexistence with Other Services

Self-Hosted binds only:
- `0.0.0.0:<chosen-udp-port>/UDP`
- `127.0.0.1:28054/TCP+UDP`

It does not modify Nginx, Apache, Caddy, SSH, or TCP ports, and can run alongside existing websites or a legacy NetBridge VPS installation by selecting a free UDP port (for example, `9443`).

## Multi-session QUIC resilience & parallel DNS

Every Self-Hosted client session maintains 3 independent Hysteria 2 QUIC candidates (`urltest`, `3 s` TLS handshake budget, `90 s` periodic health checks, `15 ms` tolerance, `interrupt_exist_connections: false`) against the configured VPS UDP port. If an ISP or NAT blackholes or throttles an individual UDP 5-tuple flow, `sing-box` automatically selects and keeps open a healthy session without dropping existing streams.

For diagnostics, an HTTP proxy client bound to `127.0.0.2`, `127.0.0.3`, or `127.0.0.4` targets candidate 1, 2, or 3 directly, while normal `127.0.0.1` and TUN traffic uses automatic selection.

On the VPS, `dnsproxy` resolves selected domains in parallel over HTTP/3 DoH (`--upstream-mode=parallel --http3 --ipv6-disabled --cache-min-ttl=60 --cache-optimistic`) using Cloudflare (`https://1.1.1.1/dns-query`) and Quad9 unfiltered (`https://9.9.9.10/dns-query`), with Quad9 (`https://dns10.quad9.net/dns-query`) as fallback.
