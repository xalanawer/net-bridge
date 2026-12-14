# Contributing to NetBridge

Thank you for your interest in contributing to NetBridge!

## Code of Conduct

All contributors and participants are expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development Setup

### Prerequisites
- **Go:** Version specified in [go.mod](../go.mod) (`go 1.27.5`).
- **Windows client development:** Windows 10/11 `x64`, PowerShell 5.1 or PowerShell 7.
- **Server / Self-Hosted development:** Go + Python 3.10+ (Linux or Windows for unit tests; Linux `x86_64` with `systemd >= 247` for live VPS testing).

### Running Tests Locally

```powershell
# Formatting check
gofmt -l .

# Static analysis (including integration build tag)
go vet ./...
go vet -tags netbridge_integration ./...
go mod verify

# Go unit tests (client + server)
go test -v -count=1 ./...

# Linux server cross-compile check
$env:GOOS='linux'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go test -c ./server/smartdns
go test -c ./server/hysteria-dns
Remove-Item smartdns.test, hysteria-dns.test
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED

# Python Self-Hosted installer checks
python -m py_compile server/selfhost/install.py
python -m unittest discover -s server/selfhost -p "*test*.py" -v
```

## Security & Privacy Rules for Pull Requests

1. **Never commit secrets or private infrastructure:** No real server IPs, private domains, SSH keys, TLS keys, DPAPI blobs, `client.local.json`, or `netbridge://v1/...` keys. Use RFC 2606 (`example.com`) and RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) placeholders in tests and docs.
2. **Never commit third-party binaries to Git:** Do not commit `sing-box.exe`, `libcronet.dll`, `wintun.dll`, `hysteria`, `dnsproxy`, or `caddy` into the source repository. Official `wintun.dll` (`0.14.1`) is downloaded and SHA-256-verified only at build/CI packaging time by `scripts/build.ps1`.
3. **Preserve SHA-256 verification:** Any update to runtime component URLs in `tools.go`, `tunnel_windows.go`, or `server/selfhost/install.py` must update all pinned SHA-256 digests and `docs/THIRD_PARTY_NOTICES.md` / `sbom.cdx.json`.
4. **Do not weaken security boundaries:** Changes affecting `--tun-worker`, Named Pipe ACLs, `%ProgramData%\NetBridge\runtime` staging, or server ACLs require accompanying unit tests.

## Pull Request Process

1. Open an issue first for substantial architectural or UI changes.
2. Keep pull requests focused and run `gofmt`, `go vet`, Go tests, and Python tests before opening a PR.
3. Update `docs/CHANGELOG.md` and relevant documentation in `docs/` when changing user-visible behavior.
4. All contributions are licensed under the project's [GPL-3.0-or-later](../LICENSE) license.
