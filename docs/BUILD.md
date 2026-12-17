# Building and Packaging NetBridge

## Prerequisites

- **Go:** `1.27.5` (matching `go.mod`), `windows/amd64` toolchain for Windows builds.
- **PowerShell:** Windows PowerShell 5.1 or PowerShell 7 (`pwsh`).
- **Python 3.10+:** For running Self-Hosted installer unit tests.
- Inno Setup 6.7.3 or later is required for `-BuildInstaller`.

## Reproducible Build Script (`scripts/build.ps1`)

The binaries, Portable ZIP, Linux `.tar.gz` bundles, and SBOM use pinned Go modules, `-trimpath`, `scripts/packrelease.go` (byte-identical across PowerShell 5.1 and `pwsh`), and fixed archive timestamps. Set `SOURCE_DATE_EPOCH` (or build from a Git checkout) to embed a deterministic UTC build date in `--version`. Output defaults to `dist/`, and `-OutDir` lets you stage a build alongside a running client.

### Release Build (Windows Portable ZIP + Optional Linux Server Tarballs)

Pass `-Version 0.2.2` explicitly when building this tag locally. The script still defaults to `0.2.0`. The GitHub release workflow derives the version from the tag.

```powershell
powershell.exe -NoProfile -File .\scripts\build.ps1 `
    -Configuration Release `
    -Version 0.2.2
```

Outputs in `dist/`:
- `NetBridge.exe` — Windows x64 GUI binary with embedded icon, `VS_VERSION_INFO`, `NetBridge.manifest` (`asInvoker`, PerMonitorV2 DPI, Windows 10/11), and `--version` metadata. The build script cross-compiles the Linux amd64 SNI relay and embeds its compressed payload for optional installation over SSH.
- `NetBridge-0.2.2-win-x64.zip` — Deterministic portable archive containing `NetBridge.exe`, `wintun.dll` (official 0.14.1, SHA-256 verified at build time), `LICENSE-wintun.txt`, `UpdateNetBridgeDomains.bat`, `client.example.json`, `LICENSE` (GPL-3.0-or-later), `THIRD_PARTY_NOTICES.md`, and `licenses/anyui/{LICENSE,NOTICE}`. (Pass `-SkipWintun` for a pure source portable build without Wintun.)
- Optional (`-BuildServer`): `netbridge-smartdns-0.2.2-linux-amd64.tar.gz` and `netbridge-hysteria-dns-0.2.2-linux-amd64.tar.gz` — Linux x86-64 Full VPS server bundles.
- `sbom.cdx.json` — Deterministic CycloneDX 1.5 inventory with the version and component reference of this build.
- `SHA256SUMS.txt` — Lowercase SHA-256 checksums for all produced artifacts.

### Debug Build

```powershell
powershell.exe -NoProfile -File .\scripts\build.ps1 `
    -Configuration Debug `
    -Version 0.2.2 `
    -OutDir dist\debug
```

Debug builds keep Go symbol tables and DWARF debug information (omitting `-s -w`).

### Windows PE Resource Generation

Windows resources (`netbridge_windows_amd64.syso`) are compiled deterministically with zero external dependencies by [scripts/genwinres.go](../scripts/genwinres.go):

```powershell
go run ./scripts/genwinres.go `
    -version 0.2.2 `
    -ico ui/utils/icon.ico `
    -manifest scripts/NetBridge.manifest `
    -out netbridge_windows_amd64.syso
```

## Building the Windows Installer (Inno Setup)

Run `./scripts/build.ps1 -Version 0.2.2 -BuildInstaller` to include setup in the local checksum manifest. Tag releases currently publish Windows-only artifacts (`NetBridge-<ver>-win-x64.zip`, `NetBridge-<ver>-win-x64-setup.exe`, `sbom.cdx.json`, `SHA256SUMS.txt`). See [UPDATES.md](UPDATES.md) for the separate private signing procedure.

After running a Release build with `scripts/build.ps1`:

```powershell
$anyUI = (go list -m -f '{{.Dir}}' github.com/kirpicheff/anyui).Trim()
& 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe' `
    "/DAppVersion=0.2.2" `
    "/DAppFileVersion=0.2.2.0" `
    "/DDistDir=..\dist" `
    "/DAnyUIDir=$anyUI" `
    "/DWintunDir=..\dist\wintun" `
    ".\scripts\installer.iss"
```

This creates `dist\NetBridge-0.2.2-win-x64-setup.exe`. Both CI and tag Release workflows verify Inno Setup compilation, `--version` output, `SHA256SUMS.txt`, and CycloneDX SBOM + pinned tool digest parity; public tag releases also publish GitHub SLSA Build Provenance attestations for all release artifacts, `sbom.cdx.json`, and `SHA256SUMS.txt`. Official `wintun.dll` (`0.14.1`) and `LICENSE-wintun.txt` are downloaded with SHA-256 verification during build and bundled in the release ZIP/installer; the client downloads `sing-box.exe` (+ `libcronet.dll`) on first connect and verifies their SHA-256 hashes.

The CI and tag workflows scan tracked files for secrets and private artifacts. Set the GitHub Actions secret `NETBRIDGE_PRIVATE_MARKERS` to a newline-separated list of private endpoints or identifiers to check for without adding their values to the repository.

## Running Tests

For the manual release matrix, recovery checks and long-running live tests, see [Release verification](VERIFICATION.md).

```powershell
# Go formatting and module verification
gofmt -l .
go mod verify

# Static analysis
go vet ./...
go vet -tags netbridge_integration ./...

# Unit tests (Windows client + Go server packages)
go test -v -count=1 ./...

# Python Self-Hosted installer tests
python -m py_compile server/selfhost/install.py
python -m unittest discover -s server/selfhost -p "*test*.py" -v
```

### Live Integration Tests (Optional)

Integration tests (`-tags netbridge_integration`) exercise live `sing-box` DNS rules, Hysteria 2 UDP STUN egress, and local recovery. **Stop any active NetBridge tunnel before running them:**

```powershell
go test -tags netbridge_integration -v -count=1 -timeout 6m .
```

## Windows signing

Set NB_SIGN_THUMBPRINT to a code signing certificate in CurrentUser/My on the trusted builder. NB_REQUIRE_SIGNING=1 fails the build if signing is unavailable. The release workflow reads these repository variables and optionally NB_WINDOWS_RUNNER for a dedicated trusted runner. Signing checks the timestamp, signer and Authenticode status before computing checksums. Without these settings local and CI artifacts can be unsigned.
