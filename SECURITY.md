# Security Policy

## Supported Versions

Security fixes are applied to the latest development branch (`main`) and the most recent tagged release.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

If you discover a security issue in NetBridge (including privilege escalation in `--tun-worker`, Named Pipe IPC flaws, DPAPI/credential handling bugs, SSH/installer injection, or server ACL bypasses):

1. Use **GitHub Private Vulnerability Reporting** (`Security → Advisories → Report a vulnerability`) on the repository if enabled, or contact the repository maintainer privately via the contact address listed on the maintainer's GitHub profile.
2. Include:
   - Affected version (`NetBridge.exe --version` or commit SHA) and OS version.
   - Component involved (Windows client, `--tun-worker`, `server/selfhost`, `server/smartdns`, etc.).
   - Clear reproduction steps or a minimal proof of concept.
   - Impact assessment and any suggested mitigation.
3. Please redact personal IPs, private domains, keys, and passwords from logs before sharing.

We aim to acknowledge reports within 5 business days and coordinate a fix before public disclosure.

## Security Architecture Highlights

The [Windows update channel](docs/UPDATES.md) uses a public Ed25519 key embedded in the installed executable. Never commit or distribute the private signing seed or its encrypted DPAPI blob. Report suspected key compromise privately and suspend signing until a trusted replacement client is distributed.

- **Privilege Separation:** The Windows desktop UI runs unelevated (`asInvoker`). Only the `--tun-worker` helper elevates via UAC to manage the Wintun adapter and NRPT rules.
- **Anti-DLL-Hijacking & Process Hardening:** `NetBridge.exe` enables `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` at process start. Before launching elevated `netbridge-sing-box.exe`, `--tun-worker` reads `sing-box.exe`, `libcronet.dll`, and `wintun.dll` into memory via reparse-safe handles (`FILE_FLAG_OPEN_REPARSE_POINT`), checks compile-time SHA-256 digests, writes verified copies into `%ProgramData%\NetBridge\runtime` (`O:BA` Owner + protected `SYSTEM` & `Administrators` DACL), purges extraneous files, launches children with a minimal sanitized system environment (`sanitizedSystemEnv`) inside a `KILL_ON_JOB_CLOSE` Job Object, and applies a restrictive process DACL to prevent non-elevated processes from terminating the tunnel.
- **Authenticated Local IPC:** The control Named Pipe uses `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`, an explicit DACL (`Administrators` + `SYSTEM`, plus the invoking user SID only when unelevated), an Admin-only `Global\NetBridge.TunWorker` mutex, `SECURITY_IDENTIFICATION` impersonation protection, bounded 1 MiB framing, and peer image path verification on both ends.
- **Credential Protection:** Saved keys and proxy credentials are encrypted with per-user Windows DPAPI (`CryptProtectData` with application-specific entropy for keys and legacy fallback), copied guest keys are excluded from Windows Clipboard History / Cloud Sync, and SSH deployments require explicit host-key SHA-256 fingerprint verification.
- **Server SSRF, Spam & Probing Protection:** Both Self-Hosted Hysteria 2 ACLs and SmartDNS SNI/Caddy rules block loopback, RFC 1918, CGNAT, link-local, metadata, host-local IPs, and outbound SMTP (`25/465/587`), while Hysteria 2 responds with HTTP 404 masquerade to unauthenticated probes. (Private IPv4-mapped IPv6 targets are blocked by Go's IPv4 CIDR matching without blocking public IPv4 via `::ffff:0:0/96`.)
