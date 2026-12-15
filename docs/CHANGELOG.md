# Changelog

All notable changes to NetBridge are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-15

Initial Windows public release (`NetBridge-0.1.0-win-x64-setup.exe` and `NetBridge-0.1.0-win-x64.zip`).

- **Client performance & low-latency TUN:** in-RAM FakeIP (`store_fakeip: false`, eliminating ~12 ms synchronous disk fsync per new subdomain), `rewrite_ttl: 60`, FakeIP TCP fast-path routing before `sniff`, tightened `sniff` timeout (`50ms`), `MTU = 1380`, and 3-session Hysteria 2 QUIC `urltest` (`tolerance: 15ms`, `up_mbps: 100`, `down_mbps: 300`, default UDP/9443).
- **Self-Hosted VPS provisioning:** embedded installer (`server/selfhost/install.py`) with Hysteria 2 `v2.14.0` (`fastOpen: true`, 16 MB/32 MB QUIC receive windows), AdGuard `dnsproxy v0.87.1` (`--upstream-mode=parallel` with Cloudflare + Quad9 unfiltered DoH, `--http3`, `--ipv6-disabled`, `--cache-min-ttl=60`, `--cache-optimistic`), automated kernel `BBR + fq` and 16 MB UDP/TCP buffer tuning, strict IPv4-only ACL, and hardened `DynamicUser=yes` systemd units.
- **Full VPS optimizations:** `sync.Pool` copy buffers and `TCP_NODELAY` in `server/smartdns/sni.go`, plus parallel HTTP/3 caching in `netbridge-dns-cache.service`.
- **Windows-only release assets:** publishes Windows portable ZIP, Inno Setup installer, CycloneDX SBOM, and `SHA256SUMS.txt` (Linux server tarballs omitted from releases for now).

## [0.2.8] - 2026-12-15

- Added universal 3-session Hysteria 2 QUIC path selection (`urltest`, `3 s` TLS handshake timeout, `90 s` periodic health checks, `interrupt_exist_connections: false`, plus startup proxy verification) for all Self-Hosted profiles so blackholed or degraded UDP 5-tuple flows never stall multiplexed TCP streams.
- Changed the default Self-Hosted setup UDP port in the desktop wizard from `443` to `9443` to avoid ISP/DPI UDP/443 QUIC throttling and allow Hysteria 2 to run without `CAP_NET_BIND_SERVICE` out of the box.
- Switched Self-Hosted VPS `dnsproxy` (`server/selfhost/netbridge-selfhost-dns.service`) from `--upstream-mode=parallel` to Cloudflare DoH (`1.1.1.1`) as primary with Quad9 DoH (`dns10.quad9.net`) as `--fallback`, eliminating parallel resolver races across divergent CDN PoPs.
- Stabilized Windows loopback DNS tests in `server/smartdns/smartdns_test.go` by reserving a shared ephemeral TCP/UDP port pair.

## [0.2.7] - 2026-12-15

- Upgraded Self-Hosted VPS provisioning (`server/selfhost/install.py`) to automatically apply high-throughput, low-latency kernel tuning (16 MB max / 1 MB default UDP buffers, `netdev_max_backlog=4096`, `fq` + `bbr` with live `tc qdisc replace` when supported, `tcp_mtu_probing=1`, `tcp_slow_start_after_idle=0`, `tcp_fastopen=3`, 16 MB TCP buffers), Hysteria 2 QUIC receive windows (`16 MB` stream / `32 MB` connection), `systemd-journald` log caps (`200M` / `14day`), and `dnsproxy` `--cache-optimistic --upstream-mode=parallel` (leaving `ufw` activation to the operator).
- Raised default Hysteria 2 client Brutal ceilings in `tunnel_config.go` to `up_mbps: 100`, `down_mbps: 300` so fast broadband connections and high-bandwidth VPS nodes are not artificially capped.

## [0.2.6] - 2026-12-14

- Added built-in HTTPS update checks (`raw.githubusercontent.com`) so public users can update directly from the app without Git for Windows (checking ~95-byte `NetBridge.sig` before downloading `NetBridge.zip`, with automatic Git Credential Manager fallback for private repositories).
- Improved Discord screen sharing and upload throughput on lossy international routes by enabling Hysteria 2 Brutal congestion control (`up_mbps: 50`, `down_mbps: 150`) and lowering Wintun MTU from `1350` to `1280` to avoid WebRTC UDP double-fragmentation.
- Raised `netbridge-selfhost.service` `MemoryMax` from `128M` to `256M` for headroom under heavy streaming traffic.

## [0.2.5] - 2026-12-14

- Bundled SHA-256-verified official `wintun.dll` (`0.14.1`) and `LICENSE-wintun.txt` into Windows release ZIP and Inno Setup installer at build/CI time (while keeping the Git source tree free of binaries).
- Added local SHA-256-verified staging of bundled `wintun.dll` in `tools.go` so release installations do not need to contact `www.wintun.net`, with runtime download fallback for pure source builds.
- Normalized `scripts/signupdate.go` to emit canonical 7-file signed update archives for `windows-updates`, preserving full compatibility with existing clients (`0.2.2`+).
- Updated Russian and English READMEs and docs with clear guidance on bundled Wintun in releases vs. building from source.

## [0.2.4] - 2026-12-14

- Moved auxiliary Markdown files (`CHANGELOG.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md`, `README_EN.md`) into `docs/` and switched the root `README.md` to Russian.
- Fixed in-app update button state handling while reconnecting (`CanStop`) and localized the installing button label (`Устанавливаем…` / `Installing…`).
- Distinguished Cloudflare bot challenges (`cf-mitigated: challenge`) from hard HTTP 403 blocks in service reachability probes so reachable Cloudflare-fronted services like Claude are not falsely marked failed.
- Guarded SLSA build provenance attestation in `.github/workflows/release.yml` to run on public repositories so private tag releases publish cleanly without 403 errors.

## [0.2.3] - 2026-12-14 (private candidate)

- Kept the install button visible on the first-run screen at the default window size when a new release is found. Added a visual regression fixture for this state.

## [0.2.2] - 2026-12-14 (private candidate)

- Added signed Windows updates from the private Git branch, backup and rollback on replacement or launch errors, and localized controls in Settings and on first launch.
- Fixed short Windows path aliases in profile selection and PowerShell handling for legacy DNS restoration.
- Corrected the Python setup action pin and Windows DACL assertion. Tightened STUN, ACL, HTTP and WebSocket verification.
- Fixed the Tests screen reporting HTTP 403 and 429 as success. Servers that reject HEAD with 405 or 501 get a bounded GET retry.
- Added installer checksums to the local release build, normalized installer payload timestamps and protected existing staging files.

## [0.2.1] - 2026-12-14

### Security & Hardening
- **Supply Chain & Dependencies:** Upgraded Go toolchain to `1.27.5`, `golang.org/x/net` to `v0.64.0`, `golang.org/x/crypto` to `v0.60.0` (eliminating all 6 `govulncheck` stdlib/net advisories), and pinned AdGuard `dnsproxy` to `v0.87.1` (resolving `GHSA-8xv2-p3c9-j63f` and cache/TLS issues).
- **Windows Client Elevation & Environment Isolation:** Enabled `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` at startup, added `sanitizedSystemEnv` to strip untrusted user environment variables (`PATH`, `TEMP`, .NET CLR profiler hooks) before launching elevated child processes, hardened `Global\NetBridge.TunWorker` mutex with an Admin-only DACL, hardened `isUntrustedPortableDir` (`GetLongPathName` + `EvalSymlinks` + Downloads/Desktop/Public/TEMP ancestor containment), added `os.OpenRoot`-anchored `safeRemoveSubtree`/`safeRemoveFile`/`safeQuarantineSnapshot`, and added application-specific DPAPI entropy (`NetBridge.Key.v1`) with legacy nil-entropy read fallback.
- **Self-Hosted Endpoint Validation & SSH Hardening:** Fixed `readSelfHostInstallation` and `readSelfHostProfiles` ignoring `publicServerIP` errors (found via fuzzing), enforced 64-char hex `certificateSha256`, switched `limitedInstallerOutput` to a 64 KiB ring-tail buffer so noisy MOTDs never truncate framed JSON replies, added JSON/query password redaction in `sanitizeErrorDetail`, and added a 15s timeout on SSH keepalive probes.
- **Server Security & Config Fixes:** Removed IPv4-blocking `::ffff:0:0/96` from `server/Caddyfile.naive.example` (where `klzgrad/forwardproxy` uses Go `net.IPNet`), fixed GREASE TLS `< 1.2` bypass in `server/smartdns/sni.go`, moved DoH concurrency slot acquisition after request body validation, added per-IP `stick-table` and SNI-required rejection in `server/haproxy.cfg.example`, enforced POSIX `0o077` mode checks on private Self-Hosted files in `server/selfhost/install.py`, hardened UFW rule matching (`allow`-only, inbound, unrestricted, safe `shlex.split`), and hardened `install()` rollback resilience.

### Network, Reliability & Performance
- **Routing & Protocol Precision:** Gated `discordProcesses` UDP rules on configured Discord domains, added `"no_drop": true` to UDP-disabled and Telegram IPv6 reject rules, enforced exact-vs-suffix matching for Antigravity and Telegram rules, fixed case-insensitive DoH/proxy host pinning, rejected numeric-only TLDs in domain validation, and bumped Hysteria 2 local UDP DNS resolver timeout to `5s`.
- **Server Reliability:** Capped Happy Eyeballs dial fan-out (max 4 per family / 8 total), serialized SNI half-close and context-abort deadlines in `relayTLSWithContext`, wired `SIGTERM` cancellation into active SNI streams, returned `SERVFAIL` on cyclic/invalid CNAME chains and clamped sub-second cache hit TTLs to `>= 1s` in `server/hysteria-dns`, added panic-safe singleflight cleanup, and normalized `dns.Fqdn` on CNAME targets in `dnsutil.CanonicalTarget`.
- **Performance & Resource Hygiene:** Eliminated 1 Hz background UI redraws while hidden in tray (`dashboardNonTrafficEqual` + visibility-gated `uptimeTicker`), cached Wintun `InterfaceIndex` for lock-free traffic polling, avoided redundant DPAPI decryptions on inactive profiles in `viewProfile()`, staged `install.py` `reinstall()` backups on disk instead of RAM, and removed confirmed dead code (`staticcheck` clean).

### Desktop UI, Installer & CI/CD
- **UI & Localization:** Fixed `ui_motion_windows.go` `lastFrame` data race, fixed toast overlay click-through (`PushOverlay`) and multi-line sizing, restored keyboard focus rings and modal focus trapping, fixed `drawSave`/`drawRoutingFooter`/Settings/Server profile endpoint overlaps, isolated secret `Input` undo history via `IDScope`, fixed `onCloseRequest` live status check, translated AI group names and nested backend errors in EN mode, and guarded async file dialogs by origin page.
- **Packaging & CI:** Added UTF-8 BOM, `--quiet` uninstall flag, `runasoriginaluser`, and `Local\NetBridge.Desktop` mutex exit wait to `scripts/installer.iss`; cleaned temporary `.syso` in `scripts/build.ps1`; pinned Inno Setup `6.7.3`, added `persist-credentials: false`, SBOM + tool digest parity checks, and `sbom.cdx.json`/`SHA256SUMS.txt` SLSA provenance subjects in GitHub Actions; fixed Linux `openssl` mock failures in `server/selfhost` Python unit tests.

## [0.2.0] - 2026-12-10

### Security & Hardening
- **Isolated `probeSelfHost` Staging:** Verified `netbridge-sing-box.exe` + `libcronet.dll` are staged into an isolated temporary directory rather than executed from `%LOCALAPPDATA%\NetBridge\tools`.
- **Anti-Reparse & Owner Enforcement:** Added `FILE_FLAG_OPEN_REPARSE_POINT` / `FILE_ATTRIBUTE_REPARSE_POINT` checks, explicit `O:BA` owner SDDL + `SeTakeOwnershipPrivilege` recovery, `file.Sync()` durability on config/DPAPI/snapshot writes, and elevated-only Named Pipe DACL when UI already runs elevated.
- **Process DACL & Clean Shutdown:** Protected `netbridge-sing-box.exe` against external non-admin termination, fixed `FreeConsole()` ordering in `stopTunProcess`, added `WM_QUERYENDSESSION`/`WM_ENDSESSION` + `NetBridge.Quit` handling, and added `--uninstall-cleanup` wired into Inno Setup.
- **Clipboard & Credential Hygiene:** Excluded copied Self-Hosted access keys from Windows Clipboard History / Cloud Sync, zeroed SSH key/passphrase buffers, restricted `KeyboardInteractive` to 1-round non-echo password prompts, and added framed JSON output in `install.py`.
- **Server & Privacy Hardening:** Added Hysteria 2 `masquerade` + outbound SMTP (`25/465/587`) blocking, neutral random self-signed CN + TLS certificate rotation (`rotate-cert`), SELinux `bin_t` labeling, `/opt` staging (supporting `noexec` `/tmp`), unified hardening (`SystemCallFilter`, `ProtectKernel*`, `RestrictNamespaces`, `LimitNOFILE=4096+`) across all 9 systemd units, and `StandardOutput=null`/`StandardError=null` on `dnsproxy` units so client domains never leak into `journald`.

### Network & Reliability
- **Leak & Compatibility Fixes:** Always bind IPv6 ULA on Wintun (`MTU 1350`) with DoT (`853`) and Firefox DoH canary (`use-application-dns.net`) blocking, scoped `sniff` to `[80,443,8080,8443]` (`150ms`) after explicit LAN bypass, persisted FakeIP cache (`store_fakeip: true`, `rewrite_ttl: 1`) with pre-final reject on unmapped FakeIPs, scoped Full VPS `smart-tcp` to port `443`, blocked all UDP for `dnsDomains` when `UDPEnabled=false`, removed Antigravity catch-all `direct` override, and added `NotifyIpInterfaceChange` + in-process `DnsFlushResolverCache`.
- **SmartDNS & Hysteria-DNS:** Enforced TLS >= 1.2 in `readHello()`, added transient `Accept()` backoff, half-close abort + per-IP SNI quota, Happy Eyeballs dialing, single-query DoH rewriting, graceful `SIGTERM` draining, and replaced soonest-expiry eviction with LRU + TTL cap + singleflight + CNAME/public-IPv4 validation in `hysteria-dns`.
- **Native SSH Route Publishing:** Replaced PowerShell `-EncodedCommand` with direct `ssh.exe` inside a Job Object performing full sync on `routes.json` and Hysteria ACL.

### Desktop UI, Packaging & Compliance
- **UI & Localization:** Removed redundant `StaticLayer("bg-base")`, stopped hidden/minimized 60 FPS animations and spinners, moved Win32 file dialogs off the render thread, fixed `ContextMenu` and compact tooltip geometry, resolved `KeyEscape`/modal shortcut conflicts, fixed `finishSetup()` preserving `ManualFirewallHint`, separated `routingDirty` vs `serverDirty`, cached domain editor counts/validation, brightened `TextMuted` for WCAG AA, and localized backend/validation messages in EN mode.
- **Packaging & Licensing:** Added `scripts/packrelease.go` for deterministic ZIP / `.tar.gz` (bundling `LICENSE` & `THIRD_PARTY_NOTICES.md` with Linux server binaries) / SBOM generation, enforced `/DAnyUIDir` and `VersionInfoVersion` in `installer.iss`, added SLSA build provenance attestation and `--prerelease` handling in `release.yml`, removed unused `dnsstamps` and dead legacy `naive`/`dnsproxy` client code, added `SPDX-License-Identifier: GPL-3.0-or-later` to all Go files, and updated `THIRD_PARTY_NOTICES.md` with verbatim BSD texts and GPLv3 §6(d) source URL.

## [0.1.0] - 2026-12-08

### Added
- Root `LICENSE` (`GPL-3.0-or-later`), `THIRD_PARTY_NOTICES.md`, and CycloneDX 1.5 SBOM (`sbom.cdx.json`).
- Secure elevated staging in `%ProgramData%\NetBridge\runtime` with protected `SYSTEM` + `Administrators` DACL and extraneous file purging (`tun_security_windows.go`).
- Explicit Named Pipe DACL (`Current User` + `Administrators` + `SYSTEM`) and peer executable path verification for IPC between UI and `--tun-worker`.
- `--version` CLI flag with version/commit/build-date injection via `-ldflags`.
- Windows PE resource generator (`scripts/genwinres.go`) embedding icon, `VS_VERSION_INFO`, and `NetBridge.manifest` (`asInvoker`, PerMonitorV2 DPI, Windows 10/11 compatibility, `longPathAware`).
- Guest access key revocation workflow (`revoke_friend`) exposed in the Self-Hosted UI (`Settings → Share connection → Revoke guest key`).
- Localized confirmation tokens (`REINSTALL` / `ПЕРЕУСТАНОВИТЬ`, `DELETE` / `УДАЛИТЬ`) across Windows client and Self-Hosted installer.
- `ssh.KeyboardInteractive` authentication fallback for PAM-enabled Linux VPS hosts during Self-Hosted setup.
- Clean VPS installer improvements (`server/selfhost/install.py`): systemd `>= 247` compatibility (Ubuntu 22.04 LTS / Debian 11), `firewalld` support alongside `ufw`, best-effort UDP socket buffer tuning (`/etc/sysctl.d/99-netbridge-udp.conf`), and `/run/netbridge-selfhost.lock`.
- Configurable `-max-sni-conns` (default `256`) and `-sni-idle-timeout` (default `10m`) with TCP keepalive in `server/smartdns`.
- UDP-first with automatic TCP fallback for loopback `dnsproxy` queries in `server/smartdns`.
- Bounded soonest-expiry cache eviction and graceful `SIGTERM`/`SIGINT` shutdown in `server/hysteria-dns`.
- Reproducible build script (`scripts/build.ps1`) supporting PowerShell 5.1 & 7, Release/Debug configurations, server cross-compilation, Portable ZIP with correct license structure, and `SHA256SUMS.txt`.
- Inno Setup Windows installer script (`scripts/installer.iss`).
- GitHub Actions CI (`ci.yml`) and tag-based Release (`release.yml`) workflows pinned to commit SHAs.
- Full English and Russian documentation (`README.md`, `README_RU.md`, `docs/*`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`).

### Changed
- Moved DPAPI decryption and Windows `HKCU` system proxy suspend/restore to the unelevated UI process, fixing standard Windows user accounts with over-the-shoulder UAC elevation.
- Lowered `sing-box` client log level from `debug` to `error` to stop writing visited domain history to disk.
- Added `HYSTERIA_DISABLE_UPDATE_CHECK=1` and `HYSTERIA_LOG_LEVEL=error` to all Hysteria 2 systemd units; excluded HTTP access/error request logs from Caddy example configs.
- Replaced 400 ms `os.Stat` polling and hidden-window 1 Hz UI redraws with event-driven status notifications and visibility-gated uptime ticks.
- Eliminated overlap between default `proxy_domains.txt` and `server/smartdns/routes.example.json`.
- Parameterized SSH host target (`NB_SSH_HOST` / second argument) and added automatic backup pruning in `UpdateNetBridgeDomains.bat`.
- Removed private domain/IP references and replaced them with RFC 2606 / RFC 5737 placeholders (`dns.example.com`, `203.0.113.10`).

### Fixed
- **Critical (`[C-1]`):** Prevented local privilege escalation via DLL hijacking (`libcronet.dll` non-KnownDLL imports) and TOCTOU tampering in `%LOCALAPPDATA%\NetBridge\tools` by verifying SHA-256 in memory and staging into Admin-only `%ProgramData%\NetBridge\runtime`.
- **High (`[H-2]`):** Enforced SHA-256 verification and Job Object `KILL_ON_JOB_CLOSE` containment in `probeSelfHost` prior to executing `sing-box.exe`.
- **High (`[H-3]`):** Preserved upstream `LICENSE-sing-box.txt` and `LICENSE-wintun.txt` during archive extraction and fixed Portable ZIP root license placement.
- **High (`[H-6]`):** Added a 15-second timeout to PowerShell NRPT restoration and added startup recovery for crashed system proxy state and stale `tun-*.log` files.
- **Medium (`[M-1]`):** Prevented non-`A`/`AAAA` DNS queries for `proxyDomains` from falling through to plain ISP `network-dns` in VPS mode.
- **Medium (`[M-3]`):** Rejected Telegram IPv6 CIDRs locally in Self-Hosted mode instead of sending them to an IPv4-only Hysteria 2 ACL.
- Fixed ignored dismiss button (`dismiss-welcome-msg`) on the Welcome screen and redundant check callout on the Dashboard/Settings screens in Global mode.
- Restored `SetConsoleCtrlHandler(0, 0)` after `FreeConsole()` in `stopTunProcess`.
- Enforced `io.LimitReader` decompression cap in `tools.go` (`extractEntry`).
- Increased Self-Hosted installer stdout/stderr buffer from 8 KiB to 64 KiB.

### Removed
- Dead `chrome_windows.go`, unused `button()` UI helper, stale `.bak` / `.exe~` / `NetBridge-test.exe` / `ui/utils/icon.png` artifacts, and legacy `.github/workflows/build.yml`.
