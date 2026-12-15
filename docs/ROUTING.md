# Routing and Domain Configuration

NetBridge uses selective domain- and CIDR-based routing so that ordinary browsing and local traffic remain direct.

## Routing Precedence

The application update check uses Git HTTPS from the Windows desktop. While a tunnel is active, existing system routes still apply to GitHub. Downloading an update leaves routing rules unchanged. Disconnect before installing it.

1. **Domains outside both lists:** Resolved via the Windows physical network adapter's standard DNS (`network-dns`, `type: local`) and sent **directly** (`final: "direct"`).
2. **Proxy list (`proxyDomains`):** Takes highest priority if a domain appears in both lists.
   - **Full VPS mode:** Assigned an in-RAM local FakeIP (`198.18.0.0/15`, plus `2001:2::/48` when IPv6 is available, `rewrite_ttl: 60`, `store_fakeip: false`). FakeIP-resolved TCP fast-paths directly over NaïveProxy (`vps-proxy`) before `sniff` (`50ms`); UDP goes over Hysteria 2 (`vps-udp`) when enabled or is rejected if UDP is disabled. Non-`A`/`AAAA` DNS queries go to your encrypted VPS DoH server (`smart`) rather than ISP DNS.
   - **Self-Hosted mode:** Assigned an in-RAM IPv4 FakeIP (`198.18.0.0/15`, `rewrite_ttl: 60`, `store_fakeip: false`), with `AAAA`/`HTTPS`/`SVCB` suppressed (`NOERROR`). FakeIP-resolved TCP fast-paths directly through Hysteria 2 (`self-hosted`) before `sniff` (`50ms`), and optional UDP routes through `self-hosted` as well.
3. **DNS & SNI list (`dnsDomains`):**
   - **Full VPS mode** — TCP/443 uses the configured DoH IP as the SNI ingress. Other TCP uses direct egress and the non-rewriting DoH /plain route unless strictSelected rejects it. Proxy rules have priority.
   - **Self-Hosted mode:** Combined with `proxyDomains` and routed through the Self-Hosted Hysteria 2 relay.
4. **Telegram IP ranges (`telegram_networks.txt`):** Automatically active whenever a Telegram apex domain (`telegram.org`, `t.me`, `telegram.me`, `telegram.dog`) is matched in `proxyDomains` or `dnsDomains`.
   - **Full VPS mode** — Telegram IPv4 uses NaïveProxy or Hysteria. An IPv4 DoH endpoint causes Telegram IPv6 CIDRs to be rejected. Check each server transport separately.
   - **Self-Hosted mode:** IPv4 Telegram CIDRs route via Hysteria 2; IPv6 Telegram CIDRs are locally rejected (`action: "reject"`, `"no_drop": true`) because the Self-Hosted server ACL is IPv4-only, prompting Telegram clients to fall back immediately to tunneled IPv4.
5. **Discord Voice UDP:** When UDP is enabled **and** a Discord domain (`discord.com`, `discord.gg`, `discordapp.com`, `discord.media`, etc.) is in your routing rules, UDP traffic from `Discord.exe`, `DiscordSystemHelper.exe`, `DiscordPTB.exe`, and `DiscordCanary.exe` routes via the dedicated Discord Hysteria 2 profile (if `discord-hysteria.dpapi` exists) or the primary Hysteria 2 relay.
6. **HTTP/3 / QUIC Toggle:** Disabled by default (`http3Enabled: false`) so browsers fall back to TCP/HTTP2 on UDP/443 for listed domains while non-QUIC UDP protocols (voice/calls) still use Hysteria 2.

## Domain Syntax

- One domain per line in the **Routing** tab (or in `dnsDomains`/`proxyDomains` in JSON).
- Lines starting with `#` are treated as service group headings (for example, `# ChatGPT`).
- In **Self-Hosted** mode and in `proxyDomains`, both `example.com` and `*.example.com` match the domain and its subdomains (`domain_suffix`).
- In **Full VPS** mode for `dnsDomains` (and when publishing `dnsDomains` to a Full VPS SmartDNS server via `UpdateNetBridgeDomains.bat`):
  - `example.com` adds an **exact** match (`domain`, unless already covered by a suffix).
  - `*.example.com` adds a **suffix** match (`domain_suffix`, automatically deduplicating covered exact entries).
  - Existing server `exclude` entries are preserved.

## Default Presets

- `DNS & SNI` default preset: [server/smartdns/routes.example.json](../server/smartdns/routes.example.json) (348 entries across AI services — ChatGPT & Codex, Claude & Claude Code, Gemini & Antigravity, Grok, Cursor, GitHub Copilot — plus Microsoft, Spotify, DeepL, ElevenLabs, Patreon, Instagram, Supercell, and shared/auth helper domains).
- `Proxy` default preset: [proxy_domains.txt](../proxy_domains.txt) (24 entries for YouTube and Telegram — zero overlap with the default DNS preset). When creating or sharing a **Self-Hosted** access key, NetBridge also automatically adds the 10 default Discord domains (`discord.com`, `discord.gg`, etc., defined in `access_key.go`) if not already present.
- UI service grouping catalog: [domain_services.txt](../domain_services.txt); Telegram DC CIDRs: [telegram_networks.txt](../telegram_networks.txt).
- Sources and rationale for default presets: [server/DOMAIN-SOURCES.md](../server/DOMAIN-SOURCES.md).

## Publishing Rules in Full VPS Mode (`publish_windows.go` & `UpdateNetBridgeDomains.bat`)

Saving routing changes in Full VPS mode publishes rules natively over Windows OpenSSH (`System32\OpenSSH\ssh.exe` inside a Windows Job Object, `BatchMode=yes`, `StrictHostKeyChecking=yes`). For manual CLI synchronization, `UpdateNetBridgeDomains.bat` provides the same workflow:

```bat
UpdateNetBridgeDomains.bat [path\to\profile.json] [ssh-host-alias]
```

- The SSH target defaults to host alias `proxy` from `%USERPROFILE%\.ssh\config`, and can be overridden via the second argument or the `NB_SSH_HOST` environment variable (see [.env.example](../.env.example)).
- On the VPS, the script validates candidate `routes.json` and Hysteria 2 ACL configs before atomically replacing them, reloads services, rolls back on failure, and keeps only the 5 most recent `.backup-*` snapshots.

## Configuration limits

The Windows worker rotates through eight `/18` IPv4 (16,384 addresses each) and `/116` IPv6 (4,096 addresses each) subnets within the reserved FakeIP pools (`198.18.0.0/15`, `2001:2::/48`), bounding per-session memory growth and avoiding immediate reuse across reconnects. When HTTP/3 is disabled (`http3Enabled: false`), UDP/443 for selected domains is rejected regardless of QUIC sniffing so ECH and unrecognized QUIC fall back promptly to TCP/443 while non-443 UDP (Discord voice, STUN, games) remains on Hysteria 2. Set `mtu` (1280–1500, default 1380), `sniffTimeoutMs` (0 uses 50 ms, maximum 1000), `extraSniffPorts` (up to 32 entries), `allowedTcpPorts` (up to 64 entries for Full VPS Naïve port alignment), `routeProcesses` (up to 32 process names), `routeCidrs` (up to 64 public IP/CIDR prefixes), `upMbps`/`downMbps` (0 preserves 100/300 defaults), and optional `backupAccessId` (independent backup Self-Hosted VPS for automatic failover) in JSON. `lockLocalProxy` enables per-session credentials and disables the Antigravity listener. `keepSystemProxy` leaves WinINet unchanged. `strictSelected` enforces fail-closed rejection for selected domains inside active TUN in both Full VPS and Self-Hosted modes; it is not an OS-wide kill switch outside TUN.
