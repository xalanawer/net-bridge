# Routing and Domain Configuration

NetBridge uses selective domain- and CIDR-based routing so that ordinary browsing and local traffic remain direct.

## Routing Precedence

The desktop checks the signed update channel over HTTPS and can fall back to Git for Windows for a private repository. While a tunnel is active, existing system routes still apply to GitHub. Downloading an update leaves routing rules unchanged. Disconnect before installing it.

1. **Domains outside both lists:** Resolved via the Windows physical network adapter's standard DNS (`network-dns`, `type: local`) and sent **directly** (`final: "direct"`).
2. **Proxy list (`proxyDomains`):** Takes highest priority if a domain appears in both lists.
   - **Full VPS mode:** Assigned an in-RAM local FakeIP (`198.18.0.0/15`, plus `2001:2::/48` when IPv6 is available, `rewrite_ttl: 60`, `store_fakeip: false`). FakeIP-resolved TCP fast-paths directly over NaïveProxy (`vps-proxy`) before `sniff` (`100ms`); UDP goes over Hysteria 2 (`vps-udp`) when enabled or is rejected if UDP is disabled. Non-`A`/`AAAA` DNS queries go to your encrypted VPS DoH server (`smart`) rather than ISP DNS.
   - **Self-Hosted mode:** Assigned an in-RAM IPv4 FakeIP (`198.18.0.0/15`, `rewrite_ttl: 60`, `store_fakeip: false`), with `AAAA`/`HTTPS`/`SVCB` suppressed (`NOERROR`). FakeIP-resolved TCP fast-paths directly through Hysteria 2 (`self-hosted`) before `sniff` (`100ms`), and optional UDP routes through `self-hosted` as well.
3. **DNS & SNI list (`dnsDomains`):**
   - **Full VPS mode** — TCP/443 uses the configured DoH IP as the SNI ingress. Other TCP uses direct egress and the non-rewriting DoH /plain route unless strictSelected rejects it. Proxy rules have priority.
   - **Self-Hosted with SNI** — Both lists share FakeIP classification. On both sides of sniffing, Proxy matches win. DNS-only TCP/443 uses the separate authenticated TLS ingress on the VPS TCP port. It accepts a single fixed CONNECT target (`sni.invalid:443`), extracts the website name from the inner ClientHello and resolves it through the VPS dnsproxy. Only public, non-local IPv4 destinations on TCP/443 are permitted. The website TLS stream stays end-to-end.
   - DNS-only UDP/443 is rejected even with HTTP/3 enabled, so compatible browsers retry over TCP. Other TCP ports and eligible UDP traffic continue through Hysteria 2. Explicit use of the local HTTP/SOCKS proxy also chooses Hysteria 2.
   - The worker probes the primary and then the configured backup at startup. If neither authenticates, or the key has a guest bandwidth cap, the client displays a warning and keeps Hysteria 2 for both lists. A failed SNI connection during the session does not retry directly. Reconnect to repeat discovery. TLS without usable SNI, including some ECH configurations, may require adding the site to Proxy.
4. **Telegram IP ranges (`telegram_networks.txt`):** Automatically active whenever a Telegram apex domain (`telegram.org`, `t.me`, `telegram.me`, `telegram.dog`) is matched in `proxyDomains` or `dnsDomains`.
   - **Full VPS mode** — Telegram IPv4 uses NaïveProxy or Hysteria. An IPv4 DoH endpoint causes Telegram IPv6 CIDRs to be rejected. Check each server transport separately.
   - **Self-Hosted mode:** IPv4 Telegram CIDRs route via Hysteria 2; IPv6 Telegram CIDRs are locally rejected (`action: "reject"`, `"no_drop": true`) because the Self-Hosted server ACL is IPv4-only, prompting Telegram clients to fall back immediately to tunneled IPv4.
5. **Discord Voice UDP:** When the built-in process rule is enabled, UDP is enabled **and** a Discord domain (`discord.com`, `discord.gg`, `discordapp.com`, `discord.media`, etc.) is in your routing rules, UDP traffic from `Discord.exe`, `DiscordSystemHelper.exe`, `DiscordPTB.exe`, and `DiscordCanary.exe` routes via the dedicated Discord Hysteria 2 profile (if `discord-hysteria.dpapi` exists) or the primary Hysteria 2 relay.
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

The worker rotates eight `/18` IPv4 (16,384 addresses per prefix) and `/116` IPv6 (4,096 addresses per prefix) generations within `198.18.0.0/15` and `2001:2::/48`. Rotation postpones reuse until wraparound. It does not bound the memory of the entire DNS stack. Applications that cache stale addresses across eight reconnects may still need a restart.

- `http3Enabled: false` rejects UDP/443 for matched TUN domains before and after sniffing. Applications decide whether to retry over TCP. An unknown IP, encrypted name or nonstandard QUIC port can evade domain matching. `strictSelected` applies to identified domains while TUN is active. It cannot provide a system-wide kill switch.
- `mtu` accepts 1280–1500 (default 1380). `sniffTimeoutMs` defaults to 100 ms at zero and accepts up to 1000. `extraSniffPorts` adds up to 32 entries.
- `allowedTcpPorts` restricts Full VPS Naïve destinations, including local HTTP/SOCKS TCP and process or IP rules. When the list is nonempty, other matching TCP ports are rejected, even with `strictSelected` off. Set at most 64 ports and match your server policy.
- `routeProcesses` accepts up to 32 names. `routeCidrs` accepts up to 64 public IP addresses or prefixes. Prefixes overlapping reserved blocks are rejected. Self-Hosted saves these choices per key. `disableDiscordProcess: true` turns off the built-in process rule. Voice traffic to raw IPs may then be direct.
- `upMbps`/`downMbps` use the 100/300 defaults at zero. In Self-Hosted, `backupAccessId` selects another saved key on a different IP for that profile. URLTest chooses by latency. Either VPS may receive DNS and user traffic even when both are healthy. Existing streams are not migrated.
- `lockLocalProxy` uses per-session credentials and disables the Antigravity listener. `keepSystemProxy` leaves WinINet unchanged.

Full VPS publishes a policy hash and an operation ID. After an interrupted SSH session, the client queries the receipt for that attempt. The server verifies the on-disk configuration digests and service states. A later client status is based on the last acknowledgement. It does not continuously poll the server for operator changes.
