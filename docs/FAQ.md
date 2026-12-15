# FAQ & Troubleshooting

## Windows Client

### Why does the update check fail?

Run NetBridge as a standard user in a writable local folder. For a public repository, NetBridge checks updates directly over HTTPS without Git. For a private repository (where direct HTTPS returns `404`), install Git for Windows with Git Credential Manager in its default location and confirm repository access with `git ls-remote https://github.com/xalanawer/net-bridge.git refs/heads/windows-updates` (the GitHub account must have read access). Use [the recovery guide](UPDATES.md) if installation fails.

### Why does Windows show a UAC prompt when clicking Connect?
NetBridge runs its user interface without administrator rights (`asInvoker`). Creating the virtual Wintun network adapter (`NetBridge`) and updating Windows routing tables requires administrator privileges, so NetBridge launches a separate `--tun-worker` helper via UAC. The helper stays alive while the app runs so subsequent Connect/Disconnect toggles do not re-prompt.

### Does NetBridge work on a standard (non-admin) Windows user account?
Yes. DPAPI credential decryption and Windows WinINet proxy suspension run in the interactive user's unelevated process, while the elevated `--tun-worker` stages verified binaries into `%ProgramData%\NetBridge\runtime`. Entering administrator credentials in the UAC prompt ("over-the-shoulder UAC") is supported.

### Conflict with another VPN, Clash, v2rayN, or proxy tool
- **FakeIP collision (`198.18.0.0/15`):** Running another TUN/FakeIP client simultaneously can hijack routes or break DNS resolution. Disconnect other TUN/VPN apps before connecting NetBridge.
- **System proxy:** NetBridge automatically suspends the Windows WinINet proxy while connected and restores it on disconnect (or on next startup after a crash). Applications that hardcode their own proxy must be set to use system/direct settings (or pointed explicitly to `127.0.0.1:8080` / `127.0.0.1:1080`).
- **AG Unlocker NRPT rules:** If legacy `AG_UNLOCKER_NRPT_V2` rules pointing to `127.0.0.53` exist for domains in your lists, NetBridge temporarily redirects them to `172.29.164.2` while connected and restores them on disconnect.

### Antivirus, Windows Defender, or SmartScreen flags `NetBridge.exe` or `netbridge-sing-box.exe`
Unsigned Go binaries and TUN/proxy tools occasionally trigger heuristic false positives or Windows SmartScreen ("Unknown publisher") warnings.
- Verify the release archive against `SHA256SUMS.txt` and GitHub build provenance attestations (`gh attestation verify`).
- You can inspect and build `NetBridge.exe` directly from source ([docs/BUILD.md](BUILD.md)).
- At runtime, the elevated `--tun-worker` verifies `sing-box.exe`, `libcronet.dll`, and `wintun.dll` against compile-time SHA-256 digests and stages `sing-box.exe` as `%ProgramData%\NetBridge\runtime\netbridge-sing-box.exe` (to prevent third-party VPN/proxy killers from terminating the generic `sing-box.exe` process name).

### Browser still bypasses NetBridge routing (DNS-over-HTTPS in browser)
If your browser has its own **Secure DNS (DoH)** enabled (e.g., Chrome/Edge/Firefox set to Cloudflare/Google DoH), browser DNS queries can travel over HTTPS directly (and negotiate ECH) instead of passing through the `NetBridge` TUN DNS hijacker. NetBridge blocks DoT/DoQ (`TCP/UDP 853`) and returns `NXDOMAIN` for Firefox's `use-application-dns.net` canary automatically, but Chrome/Edge custom DoH providers should still be disabled (or set to use the OS resolver) so the TUN adapter can apply selective FakeIP/SmartDNS routing.

### Port 8080 or 1080 is already in use
Edit `httpPort` and `socksPort` in your profile (`client.local.json` or `%LOCALAPPDATA%\NetBridge\client.json`) to free local ports, then restart NetBridge.

### Connection dropped or VPS became unreachable
NetBridge does not run an aggressive infinite reconnect loop. If the server drops or your internet disconnects, click **Disconnect** (if still active) and **Connect** again once network connectivity returns.

---

## Self-Hosted & VPS

### Self-Hosted install fails with "systemd ... is too old"
`LoadCredential=` requires `systemd >= 247` (Ubuntu 22.04 LTS+, Debian 11+, Rocky/Alma 9+). Upgrade the VPS OS image to a supported distribution.

### Self-Hosted install succeeds over SSH, but the Windows probe fails
The probe tests actual UDP connectivity to your chosen port (default `9443`).
1. Ensure UDP on that port is allowed in your **cloud provider's web firewall / security group** (not only `ufw`/`firewalld` inside the VM).
2. Confirm the server is listening:
   ```bash
   systemctl status netbridge-selfhost netbridge-selfhost-dns
   ss -lunp | grep hysteria
   ```
3. Check whether your ISP throttles or blocks your chosen UDP port (especially `UDP/443`); if so, try installing on an alternate high UDP port such as `9443` or `8443`.

### SSH login fails on a clean VPS with password authentication
NetBridge supports both standard SSH `password` and PAM `keyboard-interactive` authentication. Ensure your VPS allows password or key login in `/etc/ssh/sshd_config`, and if using a non-root user, verify passwordless sudo works (`sudo -n true`).

### How do I revoke a shared guest key or rotate the Self-Hosted TLS certificate?
- **Revoke guest key:** Open **Settings → Share connection → Revoke guest key** in NetBridge and complete the SSH confirmation. The VPS rotates only the `friend` password and restarts `netbridge-selfhost.service`; your `owner` connection continues working without reconfiguration.
- **Rotate TLS certificate:** When the Self-Hosted certificate nears expiry (NetBridge warns within 90 days) or if you want a fresh keypair, open **Settings → Rotate certificate** and confirm over SSH. NetBridge updates your local owner profile automatically; regenerate and share a new guest key if friends use your server.
