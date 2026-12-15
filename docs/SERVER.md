# Full VPS Server Documentation

This document describes the advanced multi-service VPS stack (`server/smartdns`, `server/hysteria-dns`, HAProxy, Caddy + `forwardproxy`, AdGuard `dnsproxy`, and Hysteria 2). For the automated single-click Self-Hosted deployment on a clean VPS, see [SELFHOST.md](SELFHOST.md).

Russian deployment and Smart DNS guides are also maintained in [server/DEPLOYMENT.md](../server/DEPLOYMENT.md) and [server/README.md](../server/README.md).

## Component Architecture

This guide covers Full VPS installations. For Hysteria 2 with the loopback DNS service, use [Self-Hosted deployment](SELFHOST.md). The Windows update branch contains only the client. Deploy server changes separately after validating the Linux archives and service configurations.

| Service | Default Listener | Role |
| --- | --- | --- |
| `netbridge-ingress.service` | `PUBLIC_IPV4:443/TCP` | HAProxy L4 TCP ingress. Enforces `/etc/netbridge-smartdns/client-cidrs` and splits TLS by SNI (`dns.example.com` → Caddy; all other allowed SNI → SmartDNS relay). |
| `netbridge-caddy.service` | `PUBLIC_IPV4:80/TCP`, `127.0.0.1:18444/TCP` | Caddy with `klzgrad/forwardproxy`. Handles ACME HTTP-01 certificate renewal, terminates TLS for DoH (`/dns-query`, `/dns-query/plain`), and authenticates NaïveProxy `CONNECT` tunnels via `LoadCredential`. |
| `netbridge-smartdns.service` | `127.0.0.1:18053/TCP`, `127.0.0.1:18443/TCP` | Go binary (`server/smartdns`). Serves RFC 8484 DoH and TLS SNI passthrough using a single shared `routes.json` policy (reloaded live on `SIGHUP`). |
| `netbridge-dns-cache.service` | `127.0.0.1:18054/TCP+UDP` | AdGuard `dnsproxy` caching upstream resolver (parallel HTTP/3 DoH to Cloudflare `1.1.1.1` + non-filtering Quad9 `9.9.9.10`, fallback `dns10.quad9.net`, `--cache-min-ttl=60 --cache-optimistic`). |
| `netbridge-hysteria.service` | `PUBLIC_IPV4:443/UDP` | Optional Hysteria 2 UDP relay for selected domains and Telegram IPv4 networks. |
| `netbridge-hysteria-discord.service` | `PUBLIC_IPV4:8443/UDP` | Optional dedicated Hysteria 2 UDP relay for Discord voice traffic. |
| `netbridge-hysteria-dns.service` | `127.0.0.1:18055/UDP` | Go binary (`server/hysteria-dns`). Pinned single-IPv4 resolver for Hysteria UDP sessions (bounded 4096-entry LRU cache, TTL cap, singleflight, CNAME/public-IPv4 filtering, graceful `SIGTERM`/`SIGINT` shutdown). |

## SmartDNS CLI Flags (`server/smartdns`)

| Flag | Default | Description |
| --- | --- | --- |
| `-rules` | `routes.json` | Path to JSON allowlist (`server.example.json` / `server/smartdns/routes.example.json`). |
| `-doh-bind` | `127.0.0.1:18053` | Loopback HTTP backend for DoH. |
| `-sni-bind` | `127.0.0.1:18443` | TCP SNI passthrough listener. |
| `-upstream` | `127.0.0.1:18054` | Loopback `dnsproxy` backend (queried UDP-first with automatic TCP fallback). |
| `-credential` | `""` | File containing 64-char hex DoH path token (mutually exclusive with `-allow-plain-doh`). |
| `-allow-plain-doh` | `false` | Enables bare `/dns-query` behind a trusted IP-ACL frontend (HAProxy). |
| `-publish` | `false` | Enables rewriting selected A/AAAA answers to the configured `ipv4`/`ipv6` SNI address. |
| `-max-sni-conns` | `256` | Maximum concurrent SNI relay connections (`1..65535`). |
| `-sni-idle-timeout` | `10m` | Per-stream idle timeout (paired with 30s TCP keepalive). |
| `-check` | `false` | Validates flags and rules without binding sockets. |

## Security & Hardening Checklist

- **No open proxy or open DNS resolver:** Public UDP/53 is never opened. HAProxy enforces `/etc/netbridge-smartdns/client-cidrs` before inspecting TLS; Caddy enforces `forward_proxy` credentials and blocks private/loopback/CGNAT/link-local/host-self CIDRs (private IPv4-mapped IPv6 targets are matched by Go's IPv4 CIDR rules without adding `::ffff:0:0/96`, which would match all IPv4); SmartDNS validates `publicAddress()` before relaying SNI.
- **Systemd sandboxing:** All units run under `DynamicUser=yes`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelModules/Tunables/Logs=yes`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectHostname=yes`, `RestrictSUIDSGID=yes`, `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `LockPersonality=yes`, `SystemCallArchitectures=native`, `SystemCallFilter=@system-service ~@privileged ~@resources`, `UMask=0077`, `MemoryMax`, `TasksMax`, `LimitNOFILE=4096+`, and read secrets via `LoadCredential=`.
- **Minimal logging:** All Hysteria 2 units set `HYSTERIA_LOG_LEVEL=error` and `HYSTERIA_DISABLE_UPDATE_CHECK=1`. Both `dnsproxy` units set `StandardOutput=null`/`StandardError=null` (and dual IP DoH bootstraps `1.1.1.1` + `9.9.9.10`). Caddy examples exclude `http.log.access`, `http.log.error`, `http.handlers.reverse_proxy`, and `http.handlers.forward_proxy` from journald while preserving ACME/TLS warnings.
- **Host maintenance:** Keep `ufw`/`firewalld`, `fail2ban`, key-only `sshd`, `unattended-upgrades`, and a `journald` `SystemMaxUse` cap active.

## Configuration Templates

- [server.example.json](../server.example.json) & [server/smartdns/routes.example.json](../server/smartdns/routes.example.json)
- [server/haproxy.cfg.example](../server/haproxy.cfg.example)
- [server/Caddyfile.naive.example](../server/Caddyfile.naive.example), [server/Caddyfile.ingress.example](../server/Caddyfile.ingress.example), [server/Caddyfile.doh.example](../server/Caddyfile.doh.example)
- [server/hysteria.config.example.json](../server/hysteria.config.example.json) & [server/hysteria-discord.config.example.json](../server/hysteria-discord.config.example.json)
- [server/systemd/](../server/systemd/)
