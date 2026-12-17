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
7. **Firewall and recovery**
   - Open the chosen UDP port manually by default. Explicit firewall management can add a broad rule in UFW or firewalld. Check provider rules separately.
   - The installer leaves global network and journald tuning alone. It does not undo previously applied runtime tuning.
   - If installation, reinstallation or certificate rotation is interrupted, reconnect over SSH in the wizard and select recovery. Preserve the private pending directory until rollback finishes.
8. **Verification** — An isolated Windows probe checks access. Owner credentials can be saved with a warning if the probe fails. Check ingress and retry before sharing.

## Managing an Existing Installation

Updating the desktop from GitHub does not redeploy the VPS. Manage server components separately. Check both units using `systemctl is-active netbridge-selfhost netbridge-selfhost-dns`. The relay requires the local DNS unit. The DNS unit can therefore be active without being enabled independently.

- **Attach from another PC:** Run the Self-Hosted wizard against the same VPS and select **Connect to existing setup**.
- **Reinstall** — Confirm with REINSTALL or ПЕРЕУСТАНОВИТЬ. Files are replaced individually with a recovery journal. Expect service interruption.
- **Rotate TLS Certificate:** Go to **Settings → Server configuration → Rotate TLS certificate on VPS** (`rotate-cert` action) to generate a fresh 5-year ECDSA P-256 certificate on the VPS and update your local profile (share the updated guest key afterward). NetBridge warns automatically when fewer than 90 days remain.
- **Share Guest Access:** Go to **Settings → Share connection → Generate key** to copy a `netbridge://v1/…` key (excluded from Windows Clipboard History / Cloud Sync) or save a `.netbridge` file.
- **Revocation and guest controls** — Rotate the shared `friend` password or manage up to 64 individual `guest-<id>` credentials. The owner can list IDs and UTC expiration dates, issue or revoke one key and prune expired keys via SSH. Treat every exported key as a password. `maxUpMbps` and `maxDownMbps` are client-side settings. A modified client can ignore them. Do not rely on these settings for billing or server quotas.
- **Expiration** — Each individual key defaults to 30 days. Use 0 for no expiry. For a timed key the client installs the credential-free `/etc/netbridge-selfhost/guest-expiry.py` and enables `netbridge-guest-expiry.timer`. Its oneshot service checks `guests.json` every minute on the VPS. A busy installer, a clock error or a failed service can delay revocation. Check the timer and service journal if a guest remains past its UTC deadline. On older installations use manual cleanup for existing guests until issuing a timed key with this client.
- **Availability** — Account changes, including actual expiration of active credentials, can briefly interrupt every client while the relay restarts. Listing guests and an empty cleanup leave sessions alone. A pending operator transaction requires recovery before the timer can proceed. Removal also cleans up the managed expiry helper and units.
- **Uninstall from VPS** — Confirm with DELETE or УДАЛИТЬ. Review any legacy system-wide settings and provider rules separately.

## Coexistence with Other Services

Self-Hosted listeners
- `0.0.0.0:<chosen-udp-port>/UDP`
- `127.0.0.1:28054/TCP+UDP`
- Optional SNI ingress on `0.0.0.0:<chosen-udp-port>/TCP`

## Separate SNI relay for DNS-list HTTPS

In a client packaged by `scripts/build.ps1`, select **Install SNI relay** during a new setup or when attaching to an existing managed VPS. Choose a port free for TCP as well as UDP. Allow incoming IPv4 TCP on that number in the host and provider firewalls. The firewall switch is optional. No reissue of keys is needed. A source-only `go build` can use an existing relay but does not embed the optional installer payload.

The packaged Linux amd64 `netbridge-smartdns` runs in `-selfhost-sni` mode as `netbridge-selfhost-sni.service`. It shares the managed certificate and account list via systemd credentials. Its unit follows restarts of the Hysteria service. Provisioning checks SHA-256, authenticated TLS on loopback and service status before adding an optional firewall rule. Failure rolls back the add-on independently of Hysteria. Removing the managed VPS installation removes this add-on and its owned firewall rules. A different existing SNI build is never silently overwritten.

Reconnect the Windows tunnel and check the activity log. A DNS-only HTTPS connection should show `[DNS]`. Explicit Proxy matches show `[Proxy]`. Check `systemctl status netbridge-selfhost-sni.service` and the TCP firewall if the client reports fallback. See [routing details](ROUTING.md).

## Multi-session QUIC resilience & parallel DNS

Every Self-Hosted client session maintains 3 independent Hysteria 2 QUIC candidates (`urltest`, `3 s` TLS handshake budget, `90 s` periodic health checks, `15 ms` tolerance, `interrupt_exist_connections: false`) against the configured VPS UDP port. If an ISP or NAT blackholes or throttles an individual UDP 5-tuple flow, `sing-box` automatically selects and keeps open a healthy session without dropping existing streams. Optionally, users who manage a second independent Self-Hosted VPS can assign it as a backup failover node (`backupAccessId`) in **Server & keys**, adding 2 independent backup candidates and automatic DNS failover without requiring a second server for single-VPS deployments.

For diagnostics, an HTTP proxy client bound to `127.0.0.2`, `127.0.0.3`, or `127.0.0.4` targets candidate 1, 2, or 3 directly, while normal `127.0.0.1` and TUN traffic uses automatic selection.

On the VPS, `dnsproxy` resolves selected domains in parallel over HTTP/3 DoH (`--upstream-mode=parallel --http3 --ipv6-disabled --cache-min-ttl=60 --cache-optimistic`) using Cloudflare (`https://1.1.1.1/dns-query`) and Quad9 unfiltered (`https://9.9.9.10/dns-query`), with Quad9 (`https://dns10.quad9.net/dns-query`) as fallback.
