# Routing and Domain Configuration

NetBridge uses selective domain- and CIDR-based routing so that ordinary browsing and local traffic remain direct.

## Routing Precedence

The application update check uses Git HTTPS from the Windows desktop. While a tunnel is active, existing system routes still apply to GitHub. Downloading an update leaves routing rules unchanged. Disconnect before installing it.

1. **Domains outside both lists:** Resolved via the Windows physical network adapter's standard DNS (`network-dns`, `type: local`) and sent **directly** (`final: "direct"`).
2. **Proxy list (`proxyDomains`):** Takes highest priority if a domain appears in both lists.
   - **Full VPS mode:** Assigned a local FakeIP (`198.18.0.0/15`, plus `2001:2::/48` when IPv6 is available). TCP goes over NaïveProxy (`vps-proxy`); UDP goes over Hysteria 2 (`vps-udp`) when enabled or is rejected if UDP is disabled. Non-`A`/`AAAA` DNS queries go to your encrypted VPS DoH server (`smart`) rather than ISP DNS.
   - **Self-Hosted mode:** Assigned an IPv4 FakeIP (`198.18.0.0/15`), with `AAAA`/`HTTPS`/`SVCB` suppressed (`NOERROR`), and routed (TCP + optional UDP) through Hysteria 2 (`self-hosted`).
3. **DNS & SNI list (`dnsDomains`):**
   - **Full VPS mode:** Resolved through your encrypted VPS DoH server (`smart`) and connected through the VPS SNI relay (`smart-tcp` when UDP is enabled, direct to the rewritten SNI IP otherwise).
   - **Self-Hosted mode:** Combined with `proxyDomains` and routed through the Self-Hosted Hysteria 2 relay.
4. **Telegram IP ranges (`telegram_networks.txt`):** Automatically active whenever a Telegram apex domain (`telegram.org`, `t.me`, `telegram.me`, `telegram.dog`) is matched in `proxyDomains` or `dnsDomains`.
   - **Full VPS mode:** Both IPv4 and IPv6 Telegram DC CIDRs route via NaïveProxy / Hysteria 2.
   - **Self-Hosted mode:** IPv4 Telegram CIDRs route via Hysteria 2; IPv6 Telegram CIDRs are locally rejected (`action: "reject"`, `"no_drop": true`) because the Self-Hosted server ACL is IPv4-only, prompting Telegram clients to fall back immediately to tunneled IPv4.
5. **Discord Voice UDP:** When UDP is enabled **and** a Discord domain (`discord.com`, `discord.gg`, `discordapp.com`, `discord.media`, etc.) is in your routing rules, UDP traffic from `Discord.exe`, `DiscordSystemHelper.exe`, `DiscordPTB.exe`, and `DiscordCanary.exe` routes via the dedicated Discord Hysteria 2 profile (if `discord-hysteria.dpapi` exists) or the primary Hysteria 2 relay.
6. **HTTP/3 / QUIC Toggle:** Disabled by default (`http3Enabled: false`) so browsers fall back to TCP/HTTP2 on UDP/443 for listed domains while non-QUIC UDP protocols (voice/calls) still use Hysteria 2.

## Domain Syntax

- One domain per line in the **Routing** tab (or in `dnsDomains`/`proxyDomains` in JSON).
- Lines starting with `#` are treated as service group headings (for example, `# ChatGPT`).
- Both `example.com` and `*.example.com` match the domain and its subdomains in the Windows TUN configuration (`domain_suffix`).
- When publishing `dnsDomains` to a Full VPS SmartDNS server via `UpdateNetBridgeDomains.bat`:
  - `example.com` adds an **exact** match on the server (unless already covered by a suffix).
  - `*.example.com` adds a **suffix** match on the server (automatically deduplicating covered exact entries).
  - Existing server `exclude` entries are preserved.

## Default Presets

- `DNS & SNI` default preset: [server/smartdns/routes.example.json](../server/smartdns/routes.example.json) (AI services, developer tools, auth endpoints).
- `Proxy` default preset: [proxy_domains.txt](../proxy_domains.txt) (YouTube and Telegram — zero overlap with the default DNS preset).
- Sources and rationale for default presets: [server/DOMAIN-SOURCES.md](../server/DOMAIN-SOURCES.md).

## Publishing Rules in Full VPS Mode (`publish_windows.go` & `UpdateNetBridgeDomains.bat`)

Saving routing changes in Full VPS mode publishes rules natively over Windows OpenSSH (`System32\OpenSSH\ssh.exe` inside a Windows Job Object, `BatchMode=yes`, `StrictHostKeyChecking=yes`). For manual CLI synchronization, `UpdateNetBridgeDomains.bat` provides the same workflow:

```bat
UpdateNetBridgeDomains.bat [path\to\profile.json] [ssh-host-alias]
```

- The SSH target defaults to host alias `proxy` from `%USERPROFILE%\.ssh\config`, and can be overridden via the second argument or the `NB_SSH_HOST` environment variable (see [.env.example](../.env.example)).
- On the VPS, the script validates candidate `routes.json` and Hysteria 2 ACL configs before atomically replacing them, reloads services, rolls back on failure, and keeps only the 5 most recent `.backup-*` snapshots.
