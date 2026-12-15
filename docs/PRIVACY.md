# Privacy Disclosure

This document accurately describes what data NetBridge handles, every network destination contacted by client and server components, and what logs may be written. All statements below are verified directly against the NetBridge source code and server configurations.

## Telemetry and Analytics

- **No telemetry or analytics:** NetBridge contains no telemetry, analytics, usage tracking, advertising, or crash-reporting SDKs.
- **No device identifiers:** NetBridge does not collect or transmit Windows machine GUIDs, hardware IDs, MAC addresses, or OS usernames to any third party.
- **No update-check beacons:**
  - The Windows desktop app checks for updates only on request. It first checks `https://raw.githubusercontent.com/xalanawer/net-bridge/refs/heads/windows-updates/NetBridge.sig` over HTTPS (no Git required for public repositories), downloading `NetBridge.zip` only when a newer version exists; for private repositories it falls back to Git HTTPS (`https://github.com/xalanawer/net-bridge.git`) via Git Credential Manager. GitHub receives the request IP, client headers, and authenticated account if Git fallback is used. NetBridge sends no routing profile, saved connection key, or domain list to the update repository.
  - All Hysteria 2 server unit templates set `HYSTERIA_DISABLE_UPDATE_CHECK=1`, disabling Hysteria's default startup check to `api.hy2.io`.

## Complete Inventory of Network Connections

### Windows Client (`NetBridge.exe` & `netbridge-sing-box.exe`)
0. **Application update (optional)** — Direct HTTPS check of `raw.githubusercontent.com` (`windows-updates`, with automatic Git HTTPS fallback for private repositories). See [Updates](UPDATES.md) for verification and backup retention.
1. **Runtime component downloads (user-initiated on first connect / setup):**
   - `https://github.com/SagerNet/sing-box/releases/download/v1.14.7/sing-box-1.14.7-windows-amd64.zip`
   - `https://www.wintun.net/builds/wintun-0.14.1.zip` (only when no SHA-256-verified bundled `wintun.dll` is present next to `NetBridge.exe`; prebuilt release ZIP/installer packages bundle `wintun.dll` and do not contact `www.wintun.net`)
2. **User-configured VPS connections:**
   - **Self-Hosted setup/management:** SSH (`TCP/22` or custom SSH port) to the IPv4 entered by the user (host-key SHA-256 pinned).
   - **Self-Hosted tunnel:** Hysteria 2 (`UDP/9443` by default, or custom port) to the user's VPS using 3 parallel QUIC candidate sessions (`urltest`). `sing-box` checks `https://www.gstatic.com/generate_204` through each candidate on startup, periodically during use (90 s interval), and on network interface changes. Startup also runs the proxy check listed below (`gstatic.com/generate_204`, fallback `example.com`/`example.net`). No destination history or profile data is included in the probes.
   - **Full VPS mode:** HTTPS/DoH + NaïveProxy CONNECT + SmartDNS SNI (`TCP/443`), optional Hysteria 2 (`UDP/443`, `UDP/8443`), and SSH route publishing (`ssh.exe` / `UpdateNetBridgeDomains.bat`) to the user's VPS.
3. **Unlisted domains (direct traffic):**
   - Domains **not** in your `DNS & SNI` or `Proxy` lists are resolved by your Windows network adapter's standard DNS (`network-dns`, typically your ISP or router DNS) and connected directly. Your ISP/network sees DNS queries and connections for unlisted domains.
4. **Manual connectivity check, Tests tab, and Self-Hosted key probe:**
   - When importing or deploying a Self-Hosted key (`probeSelfHost`), NetBridge stages verified `netbridge-sing-box.exe` + `libcronet.dll` into an isolated temporary directory and sends `HEAD` probes through the relay to `https://www.gstatic.com/generate_204`, `https://example.com/`, or `https://example.net/` until one responds with HTTP 2xx/3xx.
   - When the user manually clicks **Run check** (`checkGlobal`), NetBridge resolves and checks the first unselected host from `example.com`, `example.net`, `www.iana.org` (direct check), verifies TCP access via VPS, verifies UDP relay via a single RFC 5389 STUN Binding Request to `stun.cloudflare.com:3478` over SOCKS5 UDP ASSOCIATE when UDP is enabled, and checks `www.youtube.com/generate_204` or `chatgpt.com` (or another selected target) through TUN.
   - On **Tests → Run tests** (`desktop_tests_windows.go`), NetBridge sends `HEAD` to 11 endpoints (`gemini.google.com`, `chatgpt.com`, `claude.ai`, `grok.com`, `www.patreon.com`, `www.youtube.com`, `open.spotify.com`, `www.tiktok.com`, `copilot.microsoft.com`, `huggingface.co`, `discord.com`). It retries with `GET` on HTTP 405/501 and reads at most 4 KiB of the body. Responses in the 2xx/3xx range indicate endpoint reachability; Cloudflare `403` challenges (`Cf-Mitigated: challenge`) are explicitly labeled `403 CF` and FakeIP-routed targets are labeled `TUN`. Sign-in, regional access and full functionality are outside the test.

### Server Components (User's Linux VPS)
1. **Self-Hosted installer (`install.py`, during install/reinstall only):**
   - Downloads pinned `hysteria-linux-amd64` (`github.com/apernet/hysteria`) and `dnsproxy-linux-amd64` (`github.com/AdguardTeam/dnsproxy`).
2. **Upstream DNS providers (`dnsproxy` on VPS):**
   - Both Self-Hosted (`netbridge-selfhost-dns.service`, with `--ipv6-disabled`) and Full VPS (`netbridge-dns-cache.service`) resolve selected domains via parallel HTTP/3 DoH (`--upstream-mode=parallel --http3`) to **Cloudflare (`https://1.1.1.1/dns-query`)** and **Quad9 unfiltered (`https://9.9.9.10/dns-query`)**, with **Quad9 (`https://dns10.quad9.net/dns-query`)** as fallback. Both providers can receive bootstrap lookups. The resolvers see the VPS public address. Existing installations retain their previous resolver settings until the service is updated.
3. **Certificate renewal (Full VPS mode only):**
   - Caddy contacts Let's Encrypt ACME servers periodically to renew the TLS certificate for your DoH hostname.

## Logging & Local Data Storage

### Windows Client
- **Runtime `sing-box` logs:** Configured at `"level": "error"` and streamed in memory via an internal fixed ring tail (`runtimeLogTail`, max 4 KiB) rather than writing log files to disk. Normal visited domain history is **not** written to disk.
- **FakeIP & cache file (`%ProgramData%\NetBridge\state\fakeip-cache.db`):** FakeIP domain-to-synthetic-IP mappings are kept **in RAM only** (`store_fakeip: false`) and are not written to disk. `%ProgramData%\NetBridge\state\fakeip-cache.db` lives inside the Administrator-only `%ProgramData%\NetBridge\state` directory for non-FakeIP `sing-box` cache state and is removed during `--uninstall-cleanup`.
- **In-memory Activity Log:** The GUI's Activity tab keeps up to 250 high-level lifecycle messages (connect/disconnect/errors/check results) in RAM only; it is cleared when the app closes and does not record visited URLs.
- **Credentials & Profile:**
  - Encrypted credentials (`*.dpapi`) are stored under `%LOCALAPPDATA%\NetBridge\` using per-user Windows DPAPI (`CryptProtectData` with application-specific entropy for keys, with transparent read fallback for legacy profiles).
  - Plaintext domain lists, non-secret ports, and saved profile metadata (profile display names, VPS IP/port, timestamps, and aggregate byte counters `bytesRx`/`bytesTx`) live in `client.local.json` or `%LOCALAPPDATA%\NetBridge\client.json`.
  - If you manually enter a password inside `httpsProxy` or a secret DoH URL token inside `client.json`, treat that JSON file as a secret.

### Linux VPS
- **Hysteria 2:** Configured with `HYSTERIA_LOG_LEVEL=error`. Connection/domain visit logs (`reqAddr`) are not recorded in normal operation.
- **AdGuard `dnsproxy`:** Systemd unit templates set `StandardOutput=null` and `StandardError=null` so upstream exchange errors containing queried domain names are never written to `journald`.
- **Caddy (Full VPS):** Example configurations exclude `http.log.access`, `http.log.error`, `http.handlers.reverse_proxy`, and `http.handlers.forward_proxy` from journald so client IPs, requested hosts, URIs, and User-Agents are not written to logs.
- **SmartDNS (`server/smartdns`) & Hysteria DNS (`server/hysteria-dns`):** Log only startup listener addresses, rule reload/rejection notices, and optional privacy-safe aggregate counters when `-metrics-interval` is explicitly enabled; they never log queried domain names, client IPs, or SNI hostnames.
- **systemd journald:** Operators are advised to set `SystemMaxUse` (e.g., `200M`) and `MaxRetentionSec` (e.g., `14day`) in `/etc/systemd/journald.conf.d/`.

## Проверки подключения

При подключении и примерно каждые две минуты клиент проверяет системный DNS и отправляет HTTPS HEAD через локальный прокси к `www.gstatic.com` с запасными адресами `example.com` и `example.net`. Если UDP включён, клиент отправляет STUN-запрос к `stun.cloudflare.com:3478` через локальный SOCKS5. При сбоях повторные проверки идут примерно через 20 секунд, при смене сети — после короткой паузы. Проверочные узлы видят адрес выхода. Вручную можно дополнительно проверить прямой HTTPS и доступ через TUN. Успех проверки не доказывает отсутствие утечек во всех приложениях.

В Self-Hosted проверка задержек URLTest может использовать оба добавленных VPS. Каждый из них потенциально видит запросы DNS и трафик. В профиле можно отключить выбор второго сервера. При выключенной защите локальных прокси другие программы этого компьютера могут использовать HTTP и SOCKS без пароля.

Гостевая ссылка содержит секрет доступа, сертификат, выбранные правила без комментариев и, если заданы, срок и параметры скорости. Импорт только подключения исключает присланные маршруты. На VPS хранятся идентификаторы гостей и метаданные срока действия. Интерфейс списка гостей отображает имена и сроки без паролей. Выборочная маршрутизация оставляет часть соединений прямыми.
