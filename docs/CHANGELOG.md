# Changelog

All notable changes to NetBridge are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2](https://github.com/xalanawer/net-bridge/releases/tag/v0.2.2) - 2026-12-17

### Added

- Optional site route logging in Settings. The in-memory log shows the domain and selected route. Logging defaults to off and disabling it clears site entries.
- Optional authenticated SNI relay for Self-Hosted. DNS-only HTTPS uses the separate TCP listener when available. Proxy matches keep priority and use Hysteria 2. Clients warn if they fall back to Hysteria 2 at startup.

### Removed

- The Tests tab, its Ctrl+3 shortcut and the service probe list. Quick Check and automatic tunnel health checks remain available. Ctrl+4 opens Settings and Ctrl+5 opens the log.

## [0.2.1](https://github.com/xalanawer/net-bridge/releases/tag/v0.2.1) - 2026-12-15

### Fixed

- Manual checks use the current SOCKS5 credentials. Background checks report DNS, TCP and UDP separately and clear resolved failures. A response from a single website no longer determines tunnel health.
- Self-Hosted profiles retain separate secondary VPS and custom routing choices. An explicit Full VPS TCP port allowlist rejects unsupported Naïve destinations before they can fall through to a direct route.
- WinINet changes require successful recovery registration. Installer requests respect unsaved drafts. Update rollback checks the file list and both sets of file hashes before replacing files.
- Full VPS verifies the publication attempt, configuration hashes and service states when reconnecting after an SSH interruption. Cleanup preserves administrator-created backups.
- The Hysteria DNS cache retains up to four distinct public IPv4 addresses per result, including for large replies.

### Added

- Owners can list guests and revoke expired credentials. Issuing a timed key installs a systemd timer that checks expiration every minute. Revocation can interrupt active relay sessions. Bandwidth limits are enforced by the client.
- The built-in Discord process rule can be disabled. Voice connections to numeric IP addresses may then use a direct route.
- Regression tests cover guest expiration, publication receipts, update recovery, routing and concurrent FakeIP allocation.

[Compare source changes](https://github.com/xalanawer/net-bridge/compare/v0.2.0...v0.2.1)

## [0.2.0] - 2026-12-15

Reliability, security, routing accuracy, and playback stability release (`NetBridge-0.2.0-win-x64-setup.exe`, `NetBridge-0.2.0-win-x64.zip`, `sbom.cdx.json`, `SHA256SUMS.txt`).

### Routing, Stability & Playback
- **TikTok & YouTube Reliability:** Removed Hysteria 2 `fastOpen: true` on Self-Hosted VPS (eliminating `TCPFastOpenActiveFail` SYN stalls and Akamai video chunk resets on `v16-webapp-prime.tiktok.com`), switched `dnsproxy` to a consistent primary Cloudflare HTTP/3 DoH upstream (`1.1.1.1`) with Quad9 (`9.9.9.10`, `dns10.quad9.net`) as `--fallback` and natural CDN TTL refresh via `--cache-optimistic`, and added a FakeIP `UDP/443` reject fast-path before `sniff` so Chrome/Edge HTTP/3 QUIC falls back immediately to TCP/HTTP2 without waiting on fragmented post-quantum ClientHello reassembly (`sniff` default timeout raised to `100ms` for non-FakeIP flows).
- **Full VPS & Strict Routing:** Pinned `smart-tcp` TCP/443 flows with `override_address` so real-IP/DoH connections cannot leak direct, added non-443 TCP private-DNS routing (`direct-private-dns`), optional fail-closed `strictSelected` mode, custom process/CIDR routes (`routeProcesses`, `routeCidrs`), configurable `mtu`, `sniffTimeoutMs`, `extraSniffPorts`, `allowedTcpPorts`, and Hysteria bandwidth overrides (`upMbps`, `downMbps`).
- **FakeIP Lifecycle & IPv6 Detection:** Rotating 8-generation disjoint `/18` IPv4 and `/116` IPv6 FakeIP pools (`fakeip.generation`) to bound memory and prevent cross-reconnect reuse, stale FakeIP local rejection before `sniff`, and kernel-route-verified physical IPv6 detection with automatic live change monitoring.
- **Backup VPS Failover:** Optional independent secondary Self-Hosted VPS (`backupAccessId`) integrated into `urltest` failover alongside primary relay sessions.

### Connection Health, Recovery & Windows Integration
- **Separate Health Verification:** Independent adapter, DNS, TCP, UDP (RFC 5389 STUN over SOCKS5 UDP), and VPS reachability checks on connect and during periodic/interface-change background monitoring, surfacing degraded states visibly on the dashboard without masking failures.
- **Crash-Safe WinINet & Uninstall/Upgrade Safety:** Opt-out `keepSystemProxy` option, `HKCU\...\RunOnce` crash-recovery registration for interrupted WinINet proxy sessions, `WM_QUERYENDSESSION`/`WM_ENDSESSION` shutdown teardown, graceful `NetBridge.Quit` (`wParam=1`) from installer/uninstaller with extended cleanup timeouts and UAC-cancel preservation, and automatic client self-check with rollback on failed in-app upgrades.
- **Resilient Recovery & UI Responsiveness:** Exponential backoff with jitter (up to 4 retries) decoupled from traffic statistics persistence, plus moving DPAPI/config validation off the controller mutex.

### Security, Guest Access & Server Operations
- **Individual Guest Keys:** Per-guest credentials (`guest-<id>`), independent issue/revoke/rotate, TTL expiration (`expiresAt`), and owner-assigned bandwidth limits (`maxUpMbps`, `maxDownMbps`) with full backward compatibility for existing `owner`/`friend` profiles.
- **Transactional Server Provisioning & Policy Sync:** Staged atomic operations with verified rollback for Self-Hosted install/reinstall/upgrade/certificate rotation (`server/selfhost/install.py`), removal of legacy unowned sysctl/journald drop-ins, and versioned atomic Full VPS SmartDNS + Hysteria ACL publishing (`server/publish.py`) with distinct `saved` / `published` / `applied` UI status.
- **Supply Chain & Hardening:** Profile `schemaVersion: 1` with legacy migration, optional local proxy authentication (`lockLocalProxy`), multi-key Ed25519 update verification (`update_windows.go`, `scripts/signupdate.go`), Authenticode signing hook (`scripts/SignArtifact.ps1`), and bounded concurrency/metrics on `server/smartdns` and `server/hysteria-dns`.

## [0.1.0] - 2026-12-15

Initial public Windows release (`NetBridge-0.1.0-win-x64-setup.exe`, `NetBridge-0.1.0-win-x64.zip`, `sbom.cdx.json`, `SHA256SUMS.txt`).

### Windows Client & Routing
- **Selective Global TUN Mode:** Wintun adapter (`NetBridge`, `MTU 1380`, IPv4 `172.29.164.1/30` + IPv6 ULA `fd7a:746e:164::1/126`), local HTTP (`127.0.0.1:8080`) and SOCKS5 (`127.0.0.1:1080`) proxies, and optional Antigravity loopback compatibility listener (`127.0.0.1:53129`).
- **Low-Latency Tuning:** In-RAM FakeIP (`store_fakeip: false`, `rewrite_ttl: 60`), FakeIP TCP fast-path routing before `sniff` (`50ms`), and 3-session Hysteria 2 QUIC `urltest` (`tolerance: 15`, `3s` TLS handshake budget, `90s` periodic health checks, `interrupt_exist_connections: false`, Brutal `up_mbps: 100`, `down_mbps: 300`, default UDP port `9443`).
- **Native GUI & Updates:** Standalone `CGO_ENABLED=0` Go binary using `github.com/kirpicheff/anyui v0.8.21` (no WebView2/Electron), RU/EN localization, service-grouped routing editor, system tray integration, bundled SHA-256-verified `wintun.dll` (`0.14.1`) in releases, and Ed25519-signed in-app updates (direct HTTPS for public repos with automatic Git Credential Manager fallback for private repos).
- **Leak & Protocol Controls:** DNS port `53` hijacking, DoT (`853`) and Firefox DoH canary (`use-application-dns.net`) blocking, automatic Telegram DC CIDR routing (with local IPv6 reject in Self-Hosted mode), Discord process UDP routing when Discord domains are configured, WinINet proxy suspend/restore with crash recovery, and legacy AG Unlocker NRPT redirect/restore.

### Self-Hosted & Full VPS Server
- **Automated Self-Hosted Installer (`server/selfhost/install.py`):** One-click SSH provisioning on Linux `x86_64` (`systemd >= 247`) with host-key SHA-256 verification, pinned SHA-256 downloads for Hysteria 2 `v2.14.0` (`fastOpen: true`, 16 MB/32 MB QUIC receive windows, HTTP 404 masquerade) and AdGuard `dnsproxy v0.87.1` (`--upstream-mode=parallel --http3 --ipv6-disabled --cache-min-ttl=60 --cache-optimistic` with Cloudflare `1.1.1.1` + Quad9 unfiltered `9.9.9.10`, fallback `dns10.quad9.net`), kernel `BBR + fq` and 16 MB UDP/TCP buffer tuning, `journald` caps (`200M`/`14day`), `ufw`/`firewalld` rule ownership tracking, guest key sharing & revocation (`netbridge://v1/...`), TLS certificate rotation, reinstall, and clean uninstall.
- **Full VPS Stack (`server/`):** HAProxy L4 SNI ingress, Caddy `forward_proxy` (NaïveProxy/CONNECT) + DoH frontend, `server/smartdns` (with pooled 32 KiB copy buffers, `TCP_NODELAY`, Happy Eyeballs cap, TLS >= 1.2 GREASE-safe enforcement), `server/hysteria-dns` (LRU cache + singleflight), and parallel HTTP/3 caching `netbridge-dns-cache.service`.

### Security & Hardening
- **Privilege Separation:** Unelevated desktop UI (`asInvoker`) communicating with elevated `--tun-worker` over a DACL-protected local Named Pipe (`PIPE_REJECT_REMOTE_CLIENTS`, PID + executable path verification, typed config IPC over `stdin`, Admin-only `Global\NetBridge.TunWorker` mutex).
- **Anti-DLL-Hijacking & Credential Hygiene:** `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, `sanitizedSystemEnv`, reparse-safe compile-time SHA-256 verification into Admin-only `%ProgramData%\NetBridge\runtime`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, per-user Windows DPAPI (`CryptProtectData` with app entropy), clipboard history exclusion for copied keys, and strict server SSRF/SMTP/loopback ACLs.
- **Zero Telemetry & Minimal Logging:** No telemetry or analytics; `sing-box` `level: error` in-memory ring tail, `HYSTERIA_LOG_LEVEL=error`, `HYSTERIA_DISABLE_UPDATE_CHECK=1`, `dnsproxy` `StandardOutput/Error=null`, and Caddy HTTP log exclusion.
