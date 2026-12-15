# Release verification

Use a disposable test profile and a Windows VM snapshot for destructive lifecycle tests. Record OS build, client version and commit, SHA-256 manifest, timestamps and redacted results. Mark missing environments as blocked. A passing loopback relay test cannot validate system routing.

## Windows

1. On fresh Windows 10 and 11 x64 snapshots test a standard user and an administrator with UAC enabled. Start without Go, Git or cached runtime tools. Check first launch from the portable archive and per-user setup, including a Unicode directory. Confirm a missing Git installation gives an actionable message and normal setup remains usable.
2. Walk through first launch, settings, profile import, route changes, service tests and tray controls in English and Russian. Exercise keyboard navigation, 100/125/150/175/200% DPI, resize and mixed-monitor changes. Verify cancellation of UAC, then approve the TUN helper for a test connection.
3. Before, during and after connection record adapter names, routes, DNS resolvers and the current user's Internet Settings locally. On a controlled test domain compare direct traffic with routed TCP and UDP using server-side counters. Check IPv4, IPv6, DNS, HTTP/3 and WebRTC. Ensure direct routes remain direct and disabled UDP follows the configured policy. Exercise Wi-Fi changes, sleep, loss of the test server, helper exit and reboot. Verify there are no stale proxy, NRPT or route changes on disconnect and recovery.
4. Sign in to Git for Windows and [update from the previous signed client](UPDATES.md). Check the backup and unchanged profiles. Test installer upgrade, uninstall with retention, reinstall and a second uninstall on the disposable snapshot only. Ensure retained credentials still open under the original user. Verify startup shortcut, uninstall entries and application files.
5. Build twice from separate clean checkouts of the same revision and Go/Inno versions. Use `./scripts/build.ps1 -Version 0.1.0 -BuildInstaller` (optionally add `-BuildServer` when verifying Linux server tarballs). Compare every line of `dist/SHA256SUMS.txt`, inspect archive contents, check `NetBridge.exe --version` and the PE manifest. Verify the signed package separately before distribution. See [Build](BUILD.md) and [Updates](UPDATES.md).

## Self-Hosted

On a disposable supported x86-64 VPS with systemd and an independent management connection, take a snapshot, then follow [SELFHOST.md](SELFHOST.md). Install, connect, generate and revoke guest access, rerun setup and verify unrelated services, SSH, credentials, file permissions, DNS and firewall rules. Simulate a failed component download in the disposable environment. Compare configuration and service health to the pre-test state. Upgrade, reboot, uninstall and reinstall. Never use an existing production server for the destructive lifecycle.

## Long-running verification

With a working Self-Hosted profile, verified runtime tools and a pinned OpenSSH alias for the test VPS, run from a standard account:

```powershell
./scripts/soak.ps1 -SshHost proxy -Minutes 1440 -IntervalSeconds 120 -Output "$env:TEMP/netbridge-soak-24h.csv"
```

Use 4320 minutes for 72 hours. The CSV path must be new. A file with the same name plus `.stop` ends sampling after the current interval. Each interval starts and stops an isolated relay, tests HTTPS and, when enabled, UDP, reads service health and memory, local DNS latency and ICMP samples. The script observes the desktop and counts transitions of the NetBridge adapter when present. Process metrics are aggregate samples. The goroutine count belongs to each test probe. Leave the client running to collect desktop metrics. Cycle the real tunnel separately on the test VM. Inspect trends, missing samples, server restarts, transitions and thresholds before accepting the result.
