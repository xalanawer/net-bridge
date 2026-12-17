<div align="center">

# NetBridge

Selective traffic routing, encrypted DNS, and Self-Hosted relay suite for Windows 10/11 and Linux VPS.

[Русский](../README.md) · [English](README_EN.md)

[Features](#features) · [Architecture](#architecture) · [Installation](#installation) · [Usage](#usage) · [Building](#building-from-source) · [Privacy](#privacy) · [License](#license)

</div>

## Overview

**NetBridge** is a native Windows x64 desktop application written in Go using [AnyUI](https://github.com/kirpicheff/anyui) (no WebView2 or Electron), paired with Linux x86-64 server components and an automated SSH Self-Hosted installer.

Its goal is selective routing: only domains and networks listed in your routing rules are forwarded through your server, while all other traffic resolves via your Windows network adapter's standard DNS and connects directly.

## Features

- **Selective Windows TUN Mode** — Creates a virtual Wintun adapter (`NetBridge`) managed by an isolated, elevated worker process (`--tun-worker`) running pinned `netbridge-sing-box.exe` from an Administrator-only runtime directory (`%ProgramData%\NetBridge\runtime`), with DACL protection against unauthorized termination.
- **Two Server Deployment Models:**
  - **Self-Hosted (Recommended for single-click VPS setup):** Deploys Hysteria 2, local `dnsproxy` and an optional [separate SNI relay](SELFHOST.md) over SSH with host-key fingerprint pinning, SHA-256 verification, systemd sandboxing, and shareable `netbridge://v1/…` guest access keys (with owner-controlled revocation).
  - **Full VPS Stack (Advanced):** Combines HAProxy L4 SNI ingress, Caddy with `forward_proxy` (NaïveProxy/CONNECT) + DoH frontend, NetBridge Smart DNS / SNI relay (`server/smartdns`), cached `dnsproxy`, and optional Hysteria 2 UDP / Discord voice relays.
- **Encrypted Credential Storage** — Access keys and proxy profiles are encrypted at rest with Windows DPAPI (`CryptProtectData` scoped to the current user).
- **Local HTTP & SOCKS5 Proxies** — While connected in Global mode, local loopback proxies are exposed on `127.0.0.1:8080` (HTTP) and `127.0.0.1:1080` (SOCKS5) for apps needing explicit proxy configuration.
- **Domain Grouping & Search** — Organize `DNS & SNI` and `Proxy` domain lists by service, switch RU/EN interface languages, and minimize to the Windows system tray.

## System Requirements

### Windows Client
- Windows 10 or Windows 11 (`x64`).
- Administrator approval (UAC prompt) when starting the virtual TUN adapter (standard user accounts with over-the-shoulder UAC elevation are supported).
- Internet access on first connect to download the official `sing-box` (+ `libcronet.dll`) archive from GitHub (SHA-256 verified). Official `wintun.dll` is already bundled in prebuilt releases (source builds without bundled Wintun also fetch it from `wintun.net`).

### Linux VPS (Self-Hosted)
- Linux `x86_64` with `systemd >= 247` (Ubuntu 22.04+, Debian 11+, Rocky/AlmaLinux 9+, etc.).
- `python3`, `openssl`, `ss`, `ip`, and root SSH access or passwordless `sudo` (`sudo -n`).
- One open UDP port (default `9443` or custom port such as `443`) allowed in both host and cloud provider firewalls.

## Architecture

```mermaid
flowchart TD
    UI["NetBridge UI (unelevated user process)\nDPAPI decryption · System proxy suspend/restore"]
    Pipe["DACL-protected Named Pipe\n(Current User + Administrators + SYSTEM)"]
    Worker["NetBridge --tun-worker (elevated)\nSHA-256 staging -> %ProgramData%/NetBridge/runtime"]
    TUN["sing-box + Wintun (NetBridge adapter)"]
    Direct["Direct Internet\n(All unlisted domains via Windows adapter DNS)"]
    SelfHost["Self-Hosted VPS\nHysteria 2 (TCP+UDP) + local dnsproxy"]
    FullVPS["Full VPS Stack\nHAProxy -> Caddy (DoH + NaïveProxy) / SmartDNS SNI + Hysteria 2"]

    UI <--> Pipe <--> Worker --> TUN
    TUN -->|Unlisted domains| Direct
    TUN -->|Self-Hosted selected rules| SelfHost
    TUN -->|Full VPS DNS/SNI & Proxy rules| FullVPS
```

- Detailed client lifecycle & security boundaries: [CLIENT.md](CLIENT.md)
- Full VPS stack reference: [SERVER.md](SERVER.md)
- Self-Hosted deployment guide: [SELFHOST.md](SELFHOST.md)
- Routing rules & domain precedence: [ROUTING.md](ROUTING.md)

## Installation

Prebuilt Windows binaries (`NetBridge-<version>-win-x64-setup.exe`, portable ZIP `NetBridge-<version>-win-x64.zip`, `sbom.cdx.json`, and `SHA256SUMS.txt`) are published on the [Releases](https://github.com/xalanawer/net-bridge/releases) page. Prebuilt Windows releases (`setup.exe` and `.zip`) **already bundle the official signed `wintun.dll` (`0.14.1`) and `LICENSE-wintun.txt`**, fetched and SHA-256-verified at release build time so end users do not need access to `wintun.net`. You can also [build from source](BUILD.md).

### Portable ZIP (Windows)
1. Download `NetBridge-<version>-win-x64.zip` and `SHA256SUMS.txt` from Releases.
2. Verify the SHA-256 checksum (and optional GitHub SLSA Build Provenance via `gh attestation verify`):
   ```powershell
   Get-FileHash .\NetBridge-<version>-win-x64.zip -Algorithm SHA256
   ```
3. Extract to a folder of your choice and run `NetBridge.exe`.
4. On first connection, NetBridge verifies the bundled `wintun.dll` locally (without contacting `wintun.net`), downloads the pinned `sing-box` (+ `libcronet.dll`) archive from GitHub, verifies SHA-256 digests, and stages them in `%LOCALAPPDATA%\NetBridge\tools` (alongside `LICENSE-sing-box.txt` and `LICENSE-wintun.txt`).

> Neither `sing-box.exe` nor `libcronet.dll` is bundled in NetBridge archives or installers. The unmodified official `wintun.dll` (`0.14.1`) and `LICENSE-wintun.txt` are added **only to release archives/installers at build/CI time** with SHA-256 verification and are never committed to the Git source tree.
>
> **Windows SmartScreen / UAC Notice:** Official GitHub releases are currently unsigned (no commercial Authenticode certificate). Windows SmartScreen may show *"Windows protected your PC"* on first launch and UAC will display *"Unknown publisher"* when elevating `--tun-worker`. Verify `SHA256SUMS.txt` or GitHub SLSA provenance before running, or build from source.

### Windows Installer
An Inno Setup script is provided at [scripts/installer.iss](../scripts/installer.iss) for building a standard Windows installer/uninstaller (`NetBridge-<version>-win-x64-setup.exe`).

### Profile Locations
- NetBridge uses `client.local.json` next to `NetBridge.exe` in a trusted local folder. Automatic profile selection excludes temporary folders, Desktop, Downloads and Public.
- Otherwise, NetBridge stores its profile in `%LOCALAPPDATA%\NetBridge\client.json`.
- Copy [client.example.json](../client.example.json) if you want to start from a clean template.

## Usage

### First-Run Setup
1. **Enter Access Key:** Paste a `netbridge://v1/…` key or open a `.netbridge` file from a server owner. NetBridge probes connectivity through the relay before saving the key via DPAPI.
2. **Configure Your Own VPS (Self-Hosted):** Enter your VPS public IPv4, SSH port, SSH user, and desired UDP port. Compare the displayed SSH host key SHA-256 fingerprint with your VPS console (`for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$k"; done`), authenticate with a password or OpenSSH private key, and install.
3. **Share, Revoke, or Rotate Certificates:** Go to **Settings → Share connection** to generate or revoke a guest key, or **Settings → Server configuration → Rotate TLS certificate on VPS** to rotate your Self-Hosted certificate before expiry.

### Daily Operation
- Click **Connect** (or use the system tray menu) to start the `NetBridge` TUN adapter.
- Edit domain lists under **Routing** (`DNS & SNI` and `Proxy` tabs). If a domain appears in both lists, `Proxy` takes precedence.
- Run **Settings → Test connection** (or **Run check** on Overview) to verify direct resolution, FakeIP assignment, and HTTPS reachability.
- Verify the installed binary version from a terminal:
  ```powershell
  .\NetBridge.exe --version
  ```

## Updating the application

Download [v0.2.2 from GitHub Releases](https://github.com/xalanawer/net-bridge/releases/tag/v0.2.2). The in-app updater reads a separate signed channel that may lag behind Releases. To check that channel, select **Settings → Update application** or use the welcome screen.

- **Public repository (no Git required):** NetBridge checks the signed `NetBridge.sig` (~95 bytes) over built-in HTTPS from the `windows-updates` branch and downloads `NetBridge.zip` only when a newer version is available.
- **Private repository fallback:** If direct HTTPS returns `404`, NetBridge automatically falls back to **Git for Windows** with Git Credential Manager (`git credential-manager github login --browser`).

Before installation, NetBridge verifies the Ed25519 signature with its embedded public key and offers **Install and restart** for newer versions. Save edits and disconnect before installing. [Update and recovery instructions](UPDATES.md).

## Building from Source

> [!WARNING]
> **Notice when working with source code (`wintun.dll`):** The binary `wintun.dll` is **intentionally not committed to this Git repository** — it is fetched with SHA-256 verification and bundled **only in prebuilt release artifacts** (`setup.exe` and `.zip`) during build/CI.
>
> - Running `.\scripts\build.ps1` automatically fetches the official `wintun-0.14.1.zip` from `www.wintun.net` (or reuses the verified cache in `%LOCALAPPDATA%\NetBridgeBuildCache`) and bundles `wintun.dll` + `LICENSE-wintun.txt` into the output archive and installer.
> - If you build/run directly via `go build .`, `go run .`, or `.\scripts\build.ps1 -SkipWintun`, no `wintun.dll` is placed next to `NetBridge.exe`, so the client will attempt to download it from `www.wintun.net` on first connect (or you can place official `wintun.dll` 0.14.1 manually in `%LOCALAPPDATA%\NetBridge\tools` or next to `NetBridge.exe`, or use a prebuilt archive from [Releases](https://github.com/xalanawer/net-bridge/releases)).

Requires Go `1.27.5` (matching [go.mod](../go.mod)) on Windows `x64`.

```powershell
# Release Portable ZIP (with official wintun.dll) + SHA256SUMS.txt into dist/
powershell.exe -NoProfile -File .\scripts\build.ps1 -Configuration Release -Version 0.2.2

# Debug build
powershell.exe -NoProfile -File .\scripts\build.ps1 -Configuration Debug -Version 0.2.2
```

See [BUILD.md](BUILD.md) for Inno Setup installer compilation, cross-compiling Linux server binaries, and running tests.

## Limitations

- **Not an anonymity tool:** NetBridge is designed for selective routing, not full-device anonymity or traffic-analysis resistance.
- **Unlisted traffic is direct:** Domains outside your routing lists use your Windows adapter's regular DNS and connect directly without tunneling.
- **IPv6 in Self-Hosted mode:** The Self-Hosted Hysteria 2 relay uses IPv4 outbound (`public-v4`). For selected domains, `AAAA` queries return empty `NOERROR` and Telegram IPv6 CIDRs are rejected locally so clients fall back cleanly to tunneled IPv4.
- **VPN / FakeIP conflicts:** Running another TUN/VPN client that also allocates `198.18.0.0/15` or modifies Windows routing tables simultaneously can cause routing conflicts. See [FAQ.md](FAQ.md).
- **No automatic reconnect loop:** If the remote server becomes unreachable or drops the tunnel, the session reports an error and must be reconnected manually.
- In-app updates run on request in writable local folders. Use an installer to update a machine-wide installation in Program Files.

## Privacy

NetBridge contains **no telemetry, analytics, or crash-reporting SDKs**. External connections made by the client and server components are strictly limited to:
- Downloading pinned runtime components (`github.com`, `www.wintun.net`) on user action.
- Connecting to the user's own configured VPS (SSH during setup/publish, Hysteria 2 / NaïveProxy / DoH during sessions).
- Optional manual connectivity checks (`gstatic.com/generate_204`, `example.com`, `example.net`, and `www.youtube.com/generate_204` or `chatgpt.com` when the user clicks **Run check**).
- Server-side upstream DNS queries (parallel HTTP/3 DoH to `1.1.1.1` Cloudflare and `9.9.9.10` Quad9 unfiltered, with `dns10.quad9.net` as fallback).

Both client (`sing-box` log level `error`) and server unit templates (`HYSTERIA_LOG_LEVEL=error`, `HYSTERIA_DISABLE_UPDATE_CHECK=1`, Caddy HTTP access/error log exclusion) minimize logging of visited domains and client IPs. Read the complete, code-verified privacy disclosure in [PRIVACY.md](PRIVACY.md).

## Documentation

- [Client Architecture & Security](CLIENT.md)
- [Full VPS Server Guide](SERVER.md) · [Russian Deployment Reference](../server/DEPLOYMENT.md) · [Russian Smart DNS Guide](../server/README.md)
- [Self-Hosted VPS Deployment](SELFHOST.md)
- [Building & Packaging](BUILD.md)
- [Routing & Domain Lists](ROUTING.md) · [Domain Sources](../server/DOMAIN-SOURCES.md)
- [Updates & Recovery](UPDATES.md)
- [Privacy Disclosure](PRIVACY.md)
- [FAQ & Troubleshooting](FAQ.md)
- [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md)

## License

NetBridge is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [LICENSE](../LICENSE).

Third-party libraries and runtime-downloaded components are governed by their respective licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and the CycloneDX SBOM in [sbom.cdx.json](../sbom.cdx.json).

## Disclaimer

NetBridge is an independent open-source project and is not affiliated with or endorsed by Google, OpenAI, Anthropic, Discord, Telegram, SagerNet, WireGuard LLC, or any other third-party service mentioned in domain presets or documentation. Users are responsible for complying with applicable laws and service terms.
