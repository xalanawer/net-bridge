# Changelog

All notable changes to NetBridge are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
