# Third-Party Notices and Licensing

NetBridge is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [LICENSE](../LICENSE) for full terms.

## Corresponding Source (GPLv3 §6(d))

Complete corresponding source code for every NetBridge release (including build scripts, server components, and installer definitions) is publicly available at:

- **Canonical Repository:** https://github.com/xalanawer/net-bridge
- **Tagged Releases:** https://github.com/xalanawer/net-bridge/releases

NetBridge integrates Go libraries statically at build time, bundles the unmodified official signed `wintun.dll` (`0.14.1`) in prebuilt Windows release packages at build/CI time (never in Git), and orchestrates external runtime/server executables (`sing-box.exe`, `libcronet.dll`, and Linux VPS binaries) that are **not bundled** in NetBridge release archives or installers. Each component remains subject to its own license terms below.

---

## 1. Go Dependencies (Statically Linked)

| Component | Version | Source | License (SPDX) | Integration | Public / Commercial Use | Attribution / Source Duty | Compatibility with GPL-3.0-or-later |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `github.com/kirpicheff/anyui` | `v0.8.21` | https://github.com/kirpicheff/anyui | `Apache-2.0` | Static Go module (Windows GUI) | Yes / Yes | Retain `LICENSE` and `NOTICE` in distributions (`licenses/anyui/`) | Compatible (GPLv3 is one-way compatible with Apache-2.0) |
| `github.com/miekg/dns` | `v1.1.74` | https://github.com/miekg/dns | `BSD-3-Clause` | Static Go module (server DNS & tests) | Yes / Yes | Retain copyright notice, conditions, and disclaimer | Compatible |
| `golang.org/x/crypto` | `v0.60.0` | https://pkg.go.dev/golang.org/x/crypto | `BSD-3-Clause` | Static Go module (SSH client) | Yes / Yes | Retain copyright notice, conditions, and disclaimer | Compatible |
| `golang.org/x/net` | `v0.64.0` | https://pkg.go.dev/golang.org/x/net | `BSD-3-Clause` | Static Go module (publicsuffix, netutil) | Yes / Yes | Retain copyright notice, conditions, and disclaimer | Compatible |
| `golang.org/x/sys` | `v0.50.0` | https://pkg.go.dev/golang.org/x/sys | `BSD-3-Clause` | Static Go module (Win32 API) | Yes / Yes | Retain copyright notice, conditions, and disclaimer | Compatible |
| `golang.org/x/image` | `v0.48.0` | https://pkg.go.dev/golang.org/x/image | `BSD-3-Clause` | Indirect via `anyui` | Yes / Yes | Retain copyright notice, conditions, and disclaimer | Compatible |
| `golang.org/x/text` | `v0.44.0` | https://pkg.go.dev/golang.org/x/text | `BSD-3-Clause` | Indirect via `anyui`/`x/net` | Yes / Yes | Retain copyright notice, conditions, and disclaimer | Compatible |
| `github.com/godbus/dbus/v5` | `v5.2.4` | https://github.com/godbus/dbus | `BSD-2-Clause` | Indirect in `go.mod` (Linux only via `anyui`, not linked into Windows binaries) | Yes / Yes | Retain copyright notice, conditions, and disclaimer | Compatible |
| `github.com/jezek/xgb` | `v1.3.1` | https://github.com/jezek/xgb | `BSD-3-Clause` | Indirect in `go.mod` (Linux X11 only via `anyui`, not linked into Windows binaries) | Yes / Yes | Retain copyright notice, conditions, and disclaimer | Compatible |

---

## 2. External Windows Runtime Components

NetBridge does **not** commit third-party binaries into the Git source repository, and does **not** bundle `sing-box.exe` or `libcronet.dll` in release archives or installers — the Windows client downloads the official `sing-box` archive on first connect, verifies pinned SHA-256 digests, and stores files alongside `LICENSE-sing-box.txt` in `%LOCALAPPDATA%\NetBridge\tools`.

For convenience in environments where `www.wintun.net` may be unreachable, official release builds (`NetBridge-*-win-x64.zip` and `NetBridge-*-win-x64-setup.exe`) download and SHA-256-verify the unmodified official `wintun.dll` (`0.14.1`) and `LICENSE-wintun.txt` at build/CI time and bundle them alongside `NetBridge.exe` under the WireGuard Prebuilt Binaries License. The client verifies the bundled `wintun.dll` SHA-256 locally before staging it into `%LOCALAPPDATA%\NetBridge\tools`, and falls back to downloading from `www.wintun.net` for source builds without a bundled copy.

| Component | Pinned Version | Upstream Source | License | Integration | Redistribution Notes |
| --- | --- | --- | --- | --- | --- |
| **sing-box** (`sing-box.exe`) | `v1.14.7` | https://github.com/SagerNet/sing-box/releases/tag/v1.14.7 | `GPL-3.0-or-later` with Section 7 additional term (trademark/association restriction) | Downloaded by user at runtime; spawned as separate process via CLI + stdin JSON (`netbridge-sing-box.exe`) | Not bundled. NetBridge is licensed `GPL-3.0-or-later`, avoiding GPLv3 boundary ambiguity. NetBridge does not claim endorsement by or association with SagerNet / sing-box. |
| **libcronet.dll** (packaged inside official `sing-box` release) | Bundled with `sing-box v1.14.7` | Upstream Chromium / NaïveProxy Cronet build included in SagerNet `sing-box` archive (`SHA-256: 605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2`) | `BSD-3-Clause` (Chromium) + third-party Chromium component notices | Sidecar DLL staged alongside `netbridge-sing-box.exe` with SHA-256 verification | Not bundled by NetBridge; verified against pinned SHA-256 from official `sing-box` archive. |
| **Wintun** (`wintun.dll`) | `0.14.1` | https://www.wintun.net/builds/wintun-0.14.1.zip | **WireGuard Prebuilt Binaries License** (proprietary signed binary; upstream source is `GPL-2.0-only`) | Bundled unmodified in release ZIP/installer at build/CI time (with runtime fallback download for source builds); loaded by `sing-box` via Wintun Permitted API | Never committed to Git. Redistributed unmodified in release packages with verbatim `LICENSE-wintun.txt` (§3a–§3e compliance) and verified by SHA-256 at build time and runtime. |

> **Note on WebView2:** NetBridge does **not** use WebView2, Electron, or Chromium Embedded Framework. Its Windows GUI is built natively with `github.com/kirpicheff/anyui`.

---

## 3. Server-Side Components (Installed on User's VPS)

These components are installed onto the user's Linux VPS (either automatically by `server/selfhost/install.py` with SHA-256 verification, or manually following [SERVER.md](SERVER.md)). They are not bundled in NetBridge client releases.

| Component | Version | Upstream Source | License (SPDX) | Integration |
| --- | --- | --- | --- | --- |
| **Hysteria 2** (`hysteria-linux-amd64`) | `v2.14.0` | https://github.com/apernet/hysteria/releases/tag/app%2Fv2.14.0 | `MIT` | Downloaded with SHA-256 check by `install.py`; standalone systemd service |
| **AdGuard dnsproxy** (`dnsproxy-linux-amd64`) | `v0.87.1` | https://github.com/AdguardTeam/dnsproxy/releases/tag/v0.87.1 | `Apache-2.0` | Downloaded with SHA-256 check by `install.py`; standalone systemd service |
| **Caddy** (Full VPS mode) | `v2.11.9` | https://github.com/caddyserver/caddy | `Apache-2.0` | Optional operator-installed TLS/DoH frontend |
| **caddy-forwardproxy** (Full VPS mode) | `klzgrad/forwardproxy` (`e747854e7874`) | https://github.com/klzgrad/forwardproxy | `Apache-2.0` | Optional Caddy module for NaïveProxy CONNECT ingress |
| **HAProxy** (Full VPS mode) | `2.8.x` (Ubuntu package) | https://www.haproxy.org/ | `GPL-2.0-or-later` / `LGPL-2.1-or-later` | Optional operator-installed L4 TCP/SNI ingress |

---

### Optional Windows update tools

The update button invokes a separately installed [Git for Windows](https://gitforwindows.org/) and its [Git Credential Manager](https://github.com/git-ecosystem/git-credential-manager) helper. NetBridge distributes neither tool. They run as the current Windows user. The built-in signature verifier uses the Go standard library.

## 4. Project Assets

- `ui/utils/icon.ico` and `ui/utils/icon2.png`: Original project graphic assets created for NetBridge and distributed under the project's [LICENSE](../LICENSE) (`GPL-3.0-or-later`).

---

## 5. Required Notices and Verbatim License Texts

### AnyUI (`github.com/kirpicheff/anyui` v0.8.21 — Apache-2.0)

```text
AnyUI (anyui)
Copyright 2026 Artem Alabin

This product includes software developed by Artem Alabin.
```

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0. Full `LICENSE` and `NOTICE` files are distributed in `licenses/anyui/`.

### Go Extended Libraries (`golang.org/x/crypto`, `golang.org/x/net`, `golang.org/x/sys`, `golang.org/x/image`, `golang.org/x/text` — BSD-3-Clause + Go PATENTS Grant)

```text
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

Additional IP Rights Grant ("PATENTS"): Go standard and `golang.org/x/*` libraries include Google's Additional IP Rights Grant as published in Go's `PATENTS` file (https://go.dev/PATENTS).

### miekg/dns (`github.com/miekg/dns` v1.1.74 — BSD-3-Clause)

```text
Copyright (c) 2009 The Go Authors. All rights reserved.
Extensions copyright (c) 2011 Miek Gieben. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### godbus/dbus (`github.com/godbus/dbus/v5` v5.2.4 — BSD-2-Clause)

```text
Copyright (c) 2013, Georg Reinke (<guelfey at gmail dot com>), Google
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

1. Redistributions of source code must retain the above copyright notice,
this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### jezek/xgb (`github.com/jezek/xgb` v1.3.1 — BSD-3-Clause)

```text
Copyright (c) 2009 The XGB Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of the XGB Authors nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### SagerNet sing-box (Runtime-Downloaded — GPL-3.0-or-later + §7)

```text
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>
Licensed under GNU General Public License v3.0 or later.
In addition, no derivative work may use the name or imply association
with this application without prior consent.
```

### WireGuard Wintun Prebuilt Binaries (Bundled in Release Packages / Runtime Fallback — Proprietary Signed Binary)

```text
Copyright WireGuard LLC. Distributed under the Wintun Prebuilt Binaries License
(see LICENSE-wintun.txt extracted from wintun-0.14.1.zip).
NetBridge is an independent project and is not affiliated with or endorsed by
WireGuard LLC or the Wintun project.
```
