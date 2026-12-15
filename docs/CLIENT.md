# Windows Client Documentation

## Overview

`NetBridge.exe` is a standalone Windows x64 Go binary built with `CGO_ENABLED=0` and the native GUI toolkit `github.com/kirpicheff/anyui v0.8.21`. It does not depend on WebView2, Electron, .NET, or Visual C++ runtimes.

## Process Architecture & Privilege Model

NetBridge separates user interaction from privileged networking into two processes:

1. **Desktop UI Process (`NetBridge.exe`, unelevated `asInvoker`):**
   - Enforces a single instance via `Local\NetBridge.Desktop` mutex.
   - Manages configuration (`client.local.json` or `%LOCALAPPDATA%\NetBridge\client.json`), preferences (`HKCU\Software\NetBridge`), startup registration (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\NetBridge`), and system tray icon.
   - Downloads runtime components (`sing-box.exe`, `libcronet.dll`, `wintun.dll`) into `%LOCALAPPDATA%\NetBridge\tools` with SHA-256 verification and license preservation (`LICENSE-sing-box.txt`, `LICENSE-wintun.txt`).
   - Decrypts DPAPI-protected credentials (`%LOCALAPPDATA%\NetBridge\keys\<id>.dpapi`, `proxy.dpapi`, `hysteria.dpapi`, `discord-hysteria.dpapi`) in the interactive user's session.
   - Temporarily suspends and restores the interactive user's Windows WinINet proxy (`HKCU`, `proxy-flags.before`) while the TUN adapter is active, including automatic crash recovery at startup.

2. **Elevated TUN Worker (`NetBridge.exe --tun-worker <token> --parent <pid>`, Administrator via UAC):**
   - Spawned on demand when connecting and reused across connect/disconnect toggles until the desktop app exits.
   - Communicates exclusively over a local-only Named Pipe (`\\.\pipe\NetBridge-TUN-<hex>`) created with `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS` and an explicit protected DACL (`SYSTEM`, `Administrators`, and the invoking user SID).
   - The desktop matches the pipe client's PID to the process handle returned by `ShellExecuteExW`. The worker checks the desktop's PID and executable path before preparing privileged directories.
   - The desktop decrypts DPAPI-protected profiles and sends a typed request. The worker constructs the sing-box JSON from that request to constrain the configuration accepted across the elevation boundary.
   - Receives structured, typed `tunStartRequest` fields (never raw arbitrary `sing-box` JSON) and generates the `sing-box` configuration itself via `config.tunnelConfig(...)`, passing it exclusively over `stdin`.
   - Stages verified copies of `sing-box.exe` (as `netbridge-sing-box.exe`), `libcronet.dll`, and `wintun.dll` into `%ProgramData%\NetBridge\runtime` (`O:BA` Owner + protected `SYSTEM` & `Administrators` DACL) after reading bytes via reparse-safe handles and verifying compile-time SHA-256 digests. Any extraneous files in `%ProgramData%\NetBridge\runtime` are purged before launch to prevent DLL hijacking, and a restrictive process DACL blocks non-admin external termination.
   - Runs `netbridge-sing-box.exe` inside a Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, sanitized minimal system environment (`sanitizedSystemEnv`), `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, an idle auto-exit timeout (`10 minutes`), local proxy ports `>= 1024`, and a `1 MiB` IPC message frame limit.
   - Streams `netbridge-sing-box.exe` error diagnostics into a bounded in-memory ring buffer rather than writing log files to disk.
   - Redirects any legacy AG Unlocker NRPT rules (`127.0.0.53`) matching active domains to `172.29.164.2` while connected, saving the snapshot in `%ProgramData%\NetBridge\state\legacy-dns.before.json` and restoring it on disconnect or next worker startup.

## Command-Line Flags

| Flag | Purpose |
| --- | --- |
| `--version` | Prints application version, commit SHA, and build timestamp to stdout and exits. |
| `--after-update <pid>` | Internal restart flag. Waits up to 45 seconds for the previous desktop before acquiring the single-instance mutex. See [Updates](UPDATES.md). |
| `--config <path>` | Uses an explicit JSON profile path instead of `client.local.json` / `%LOCALAPPDATA%\NetBridge\client.json`. |
| `--windows-startup` | Used by the Windows autostart registry entry to start minimized in tray and auto-connect. |
| `--fresh-client` | Launches an isolated temporary profile under `%LOCALAPPDATA%\NetBridge\test-clients\<id>` for testing first-run key import without altering your primary profile. |
| `--uninstall-cleanup` | Restores WinINet proxy flags, cleans temporary `test-clients`, and (with UAC if needed) restores NRPT snapshots and removes `%ProgramData%\NetBridge`. Invoked by the Inno Setup uninstaller (with `--quiet` to suppress modal error dialogs). |
| `--cleanup-machine`, `--quiet` | Internal elevated machine-cleanup flag (`--cleanup-machine`) and silent error suppression flag (`--quiet`). |
| `--tun-worker`, `--parent` | Internal flags used when launching the elevated TUN worker. |

## Network Interfaces & Ports

While connected in Global mode, `netbridge-sing-box.exe` creates:
- **Wintun interface `NetBridge`:** `172.29.164.1/30` and IPv6 ULA `fd7a:746e:164::1/126` (capturing stray IPv6 DNS/traffic even on IPv4-only hosts), default MTU `1380`, `mixed` stack, `auto_route`, `strict_route`.
- **Leak & Protocol Controls:** DNS port `53` hijacked; DoT (`853`) rejected with `no_drop: true`; Firefox DoH canary (`use-application-dns.net`) answered with `NXDOMAIN`; LAN/RFC1918 bypass and FakeIP-resolved TCP fast-path for selected domains are applied prior to `sniff`; protocol sniffing defaults to `[80, 443, 8080, 8443]` with a `100ms` timeout. The profile can set `extraSniffPorts` and `sniffTimeoutMs`.
- **FakeIP ranges & Cache:** `198.18.0.0/15` (and `2001:2::/48` in VPS mode when IPv6 is available), `rewrite_ttl: 60`, kept in RAM (`store_fakeip: false`) to avoid synchronous disk fsync stalls per new subdomain while `%ProgramData%\NetBridge\state\fakeip-cache.db` stays enabled for general `sing-box` cache metadata; unmapped FakeIP packets are rejected before `final: direct`.
- **Loopback proxies:** HTTP on `127.0.0.1:8080` and SOCKS5 on `127.0.0.1:1080` (configurable via `httpPort` / `socksPort` `>= 1024` in profile JSON).
- **Antigravity compatibility:** NetBridge automatically routes Antigravity model APIs present in the domain lists. If `lockLocalProxy` is off and port `127.0.0.1:53129` is available, the session also exposes a loopback HTTP proxy for clients already configured with that address. Non-API requests fall through to standard split-routing rules. The listener closes with the session.

## System Settings Recovery

- **Normal Disconnect:** Sends `CTRL_C_EVENT` (graceful shutdown) with 5s timeout, falls back to `TerminateJobObject`, restores NRPT rules, restores WinINet proxy flags, flushes Windows DNS cache in-process (`dnsapi.dll!DnsFlushResolverCache`), and waits up to 3s for the `NetBridge` adapter to disappear. Network interface changes are monitored via `iphlpapi.dll!NotifyIpInterfaceChange`.
- **After Crash or Power Loss:**
  - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` ensures the OS kernel terminates `netbridge-sing-box.exe` when the worker exits.
  - On next UI startup, if the `NetBridge` adapter is not active, NetBridge automatically restores `proxy-flags.before` (quarantining corrupt snapshots) and removes stale `test-clients` directories.
  - On next `--tun-worker` startup, stale runtime/probe directories and legacy `%ProgramData%\NetBridge\logs\tun-*.log` files (if present) are cleaned and any leftover `%ProgramData%\NetBridge\state\legacy-dns.before.json` NRPT snapshot is automatically restored.
