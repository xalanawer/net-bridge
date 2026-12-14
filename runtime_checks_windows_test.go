// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func BenchmarkRuntimeVerifyComponent(b *testing.B) {
	dir := b.TempDir()
	data := bytes.Repeat([]byte{0x42}, 8<<20)
	want := fmt.Sprintf("%x", sha256.Sum256(data))
	if err := os.WriteFile(filepath.Join(dir, "component.bin"), data, 0600); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if err := verifyComponentFile(dir, "component.bin", want); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRuntimeComponentRollback(t *testing.T) {
	var body bytes.Buffer
	archive := zip.NewWriter(&body)
	for _, file := range []string{"main.exe", "side.dll"} {
		w, err := archive.Create(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("next")); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body.Bytes())
	}))
	defer server.Close()
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("next")))
	c := component{file: "main.exe", sidecar: "side.dll", fileDigest: digest, sidecarDigest: digest, checksum: fmt.Sprintf("%x", sha256.Sum256(body.Bytes())), url: server.URL}
	for _, failure := range []string{"license", "checksum", "write"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{c.file, c.sidecar} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("previous"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			comp := c
			switch failure {
			case "license":
				comp.license, comp.licenseDest = "LICENSE", "license.txt"
			case "checksum":
				comp.fileDigest = strings.Repeat("0", 64)
			case "write":
				name, err := windows.UTF16PtrFromString(filepath.Join(dir, c.file))
				if err != nil {
					t.Fatal(err)
				}
				h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer windows.CloseHandle(h)
			}
			if err := installComponent(context.Background(), dir, comp); err == nil {
				t.Fatal("broken update accepted")
			}
			for _, name := range []string{c.file, c.sidecar} {
				data, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil || string(data) != "previous" {
					t.Errorf("lost previous %s: %v", name, err)
				}
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 2 {
				t.Errorf("unexpected files after rollback: %v, %v", files, err)
			}
		})
	}
	dir := t.TempDir()
	if err := installComponent(context.Background(), dir, c); err != nil || !installed(dir, c) {
		t.Fatalf("valid download did not install: %v", err)
	}
}

func TestRuntimeIPCRequiresCompleteFrame(t *testing.T) {
	for _, msg := range []string{"{}", "{\"command\":\"start\"}"} {
		if _, err := readLimitedLine(bufio.NewReader(strings.NewReader(msg)), maxTunIPCMessageSize); err == nil {
			t.Errorf("accepted a partial frame: %q", msg)
		}
	}
}

func FuzzRuntimeIPC(f *testing.F) {
	f.Add([]byte("{\"command\":\"stop\"}\n"))
	f.Add([]byte("{\"command\":\"start\",\"start\":{\"config\":{\"httpPort\":8080}}}\r\n"))
	f.Add([]byte("{\"command\":null}"))
	f.Add([]byte{0, '\n', 255})
	f.Fuzz(func(t *testing.T, data []byte) {
		frame, err := readLimitedLine(bufio.NewReaderSize(bytes.NewReader(data), 64), maxTunIPCMessageSize)
		end := bytes.IndexByte(data, '\n') + 1
		if end == 0 || end > maxTunIPCMessageSize {
			if err == nil {
				t.Fatal("accepted incomplete or oversized frame")
			}
			return
		}
		if err != nil || !bytes.Equal(frame, data[:end]) {
			t.Fatalf("frame lost or corrupted: %v", err)
		}
		var cmd tunCommand
		if decodeTunFrame(frame, &cmd) == nil {
			if _, err := json.Marshal(cmd); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestRuntimeRejectsMalformedIPC(t *testing.T) {
	for _, invalid := range []string{"null", "[]", "{}{}", "{\"extra\":1}", "{\"command\":\"\xff\"}"} {
		var cmd tunCommand
		if decodeTunFrame([]byte(invalid), &cmd) == nil {
			t.Errorf("accepted malformed command %q", invalid)
		}
	}
	for _, size := range []int{maxTunIPCMessageSize - 1, maxTunIPCMessageSize, maxTunIPCMessageSize + 1} {
		msg := strings.Repeat("x", size-1) + "\n"
		_, err := readLimitedLine(bufio.NewReader(strings.NewReader(msg)), maxTunIPCMessageSize)
		if (err != nil) != (size > maxTunIPCMessageSize) {
			t.Errorf("frame length %d: %v", size, err)
		}
	}
}

func TestRuntimeLogTailBoundAndRedaction(t *testing.T) {
	var tail runtimeLogTail
	var written []byte
	for i, n := range []int{1, 0, 67, 4000, 28, 1, 512, 4095, 4096, 32 << 10, 4} {
		p := bytes.Repeat([]byte{byte(i)}, n)
		if got, err := tail.Write(p); got != n || err != nil {
			t.Fatalf("write %d: %d bytes, %v", i, got, err)
		}
		written = append(written, p...)
		if !bytes.Equal(tail.data[:tail.used], written[max(len(written)-4096, 0):]) || tail.truncated != (len(written) > 4096) {
			t.Fatalf("incorrect diagnostic after write %d", i)
		}
	}
	for _, detail := range []string{
		"https://user:secret@example.net/",
		"https://example.net/secret/dns-query",
		"hysteria2://secret@example.com",
		"netbridge://v1/secret",
		"friend:secret012345678901234567890123",
	} {
		if got := extractSingBoxErrorDetail("FATAL[00] "+detail, false); strings.Contains(got, "secret") || !strings.Contains(got, "FATAL") {
			t.Fatal("invalid diagnostic redaction")
		}
	}
	if got := extractSingBoxErrorDetail("partial-secret-fragment", true); got != "" {
		t.Fatal("truncated line must not be used for diagnostics")
	}
}

func TestRuntimeDPAPISizeLimitRetainsKey(t *testing.T) {
	dir := t.TempDir()
	const id = "44000feb840b4be248c6a93c6f7a94b4"
	saved := storedAccess{Connection: sampleAccess(t), Preferences: &keyPreferences{HTTP3Enabled: true}}
	if err := writeStoredAccess(dir, id, saved); err != nil {
		t.Fatal(err)
	}
	saved.Invite = strings.Repeat("x", maxProtectedProfileSize)
	if err := writeStoredAccess(dir, id, saved); err == nil {
		t.Fatal("oversized access accepted")
	}
	got, err := loadStoredAccess(dir, id)
	if err != nil || got.Invite != "" || got.Preferences == nil || !got.Preferences.HTTP3Enabled {
		t.Fatalf("oversized update corrupted prior profile: %v", err)
	}
}

func TestRuntimeLegacyDNSPowerShellCompletion(t *testing.T) {
	const id = "{AAC026BC-2AB6-41AB-BBBC-F899BC08F098}"
	// Replace both cmdlet names before launching PowerShell. No NRPT cmdlets
	// or system DNS configuration are touched, even if a fixture fails.
	code := legacyDNSScript(unlockerResolver, tunnelResolver)
	code = strings.NewReplacer("Get-DnsClientNrptRule", "Get-TestRule", "Set-DnsClientNrptRule", "Set-TestRule").Replace(code)
	fixture := fmt.Sprintf(`function Get-TestRule { return @{Name='%s'; Comment='%s'; NameServers=@('%s')} }
function Set-TestRule { param($Name, $NameServers) if ($Name -ne '%s' -or $NameServers -ne '%s') {throw 'incorrect arguments'}; $script:written = $true }
`, id, unlockerMarker, unlockerResolver, id, tunnelResolver)
	expectWrite := fixture + code + "if (-not $script:written) { throw 'missing write' }\n"
	longInput := strings.Fields(strings.Repeat("{00000000-0000-0000-0000-000000000000} ", 1000) + id)
	for _, tc := range []struct {
		name    string
		input   string
		ids     []string
		wantErr bool
	}{
		{"complete", expectWrite, []string{id}, false},
		{"long-list", expectWrite, longInput, false},
		{"missing-completion", "exit 0\n", []string{id}, true},
		{"failed-write", strings.Replace(fixture, "if ($Name", "throw 'simulated failure'; if ($Name", 1) + code, []string{id}, true},
		{"changed-resolver", strings.Replace(fixture, unlockerResolver, "127.0.0.8", 1) + "function Set-TestRule { throw 'unexpected write' }\n" + code, []string{id}, false},
		{"unselected-id", fixture + "function Set-TestRule { throw 'unexpected write' }\n" + code, []string{longInput[0]}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			if err := runLegacyDNSScript(ctx, tc.input, tc.ids); (err != nil) != tc.wantErr || ctx.Err() != nil {
				t.Fatalf("unexpected script result: %v", err)
			}
		})
	}
}

func TestRuntimeRefuseUserOwnedDirectory(t *testing.T) {
	dir := t.TempDir()
	snapshot := func() string {
		t.Helper()
		sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return sd.String()
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		// Give this disposable test directory an explicit user owner under
		// elevated CI, where the normal default may be Administrators.
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, user.User.Sid, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	before := snapshot()
	if err := ensureAdminOnlyDir(dir); err == nil {
		t.Fatal("unexpectedly adopted a user-owned directory")
	}
	if snapshot() != before {
		t.Fatal("rejected directory owner or DACL was changed")
	}
}

func TestRuntimeLocalToolsDir(t *testing.T) {
	for _, name := range []string{`\\host\share`, `\\?\C:\temp`, "relative", `C:\folder:stream`, `C:\folder.\dir`, `C:\NUL`} {
		if err := validateLocalToolsDir(name); err == nil {
			t.Errorf("accepted invalid directory %q", name)
		}
	}
	source := filepath.Join(t.TempDir(), "каталог с пробелами")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	data := []byte("component")
	path := filepath.Join(source, "файл.bin")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	if got, err := readVerifiedBytes(path, sum); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("local unicode path rejected: %v", err)
	}
	if err := os.Link(path, filepath.Join(source, "other.bin")); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedBytes(path, sum); err == nil {
		t.Fatal("accepted hard-linked component")
	}
}

func TestRuntimeSnapshotInvalidFlags(t *testing.T) {
	for _, saved := range []string{"0", "16", "4294967295", "invalid"} {
		path := filepath.Join(t.TempDir(), "proxy-flags.before")
		if err := os.WriteFile(path, []byte(saved), 0600); err != nil {
			t.Fatal(err)
		}
		if err := restoreProxySnapshot(path, func(next *uint32) (uint32, error) {
			t.Errorf("applied invalid proxy flags %q", saved)
			return directProxyFlags, nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid snapshot still active")
		}
	}
}

func TestRuntimeDiagnosticRouting(t *testing.T) {
	for _, tc := range []struct {
		c              config
		direct, routed string
	}{
		{config{DNSDomains: "youtube.com"}, "example.com", ""},
		{config{DNSDomains: "*.youtube.com"}, "example.com", "www.youtube.com"},
		{config{DNSDomains: "youtube.com", AccessID: "self-hosted"}, "example.com", "www.youtube.com"},
		{config{ProxyDomains: "youtube.com"}, "example.com", "www.youtube.com"},
		{config{ProxyDomains: "example.com\nexample.net\niana.org"}, "", "example.com"},
		{config{DNSDomains: "chatgpt.com\nexample.com"}, "example.net", "chatgpt.com"},
	} {
		direct, routed := diagnosticTargets(tc.c)
		if direct != tc.direct || routed != tc.routed {
			t.Errorf("got direct=%q routed=%q, want %q/%q", direct, routed, tc.direct, tc.routed)
		}
	}
	_, fakeNet, _ := net.ParseCIDR(fakeIPv4)
	fake, real := net.ParseIP("198.18.1.1"), net.ParseIP("192.0.2.1")
	for _, routed := range []bool{false, true} {
		if diagnosticAnswersMatch([]net.IP{fake, real}, fakeNet, routed) || diagnosticAnswersMatch(nil, fakeNet, routed) {
			t.Error("mixed or empty response passed diagnostics")
		}
		if diagnosticAnswersMatch([]net.IP{real}, fakeNet, routed) == routed || diagnosticAnswersMatch([]net.IP{fake}, fakeNet, routed) != routed {
			t.Error("valid direct/fake response misclassified")
		}
	}
}

func TestRuntimeComponentRedirectPolicy(t *testing.T) {
	for _, tc := range []struct {
		url   string
		hops  int
		allow bool
	}{
		{"https://assets.example.com/download", 1, true},
		{"http://assets.example.com/download", 1, false},
		{"https://user@example.com/download", 1, false},
		{"https://assets.example.com/download", 10, false},
	} {
		req, err := http.NewRequest(http.MethodGet, tc.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if (checkComponentRedirect(req, make([]*http.Request, tc.hops)) == nil) != tc.allow {
			t.Fatalf("unexpected component redirect policy for %s", tc.url)
		}
	}
}

func TestRuntimeRecoveryRequiresCleanShutdown(t *testing.T) {
	exit := retryableTunExit{errors.New("unexpected exit")}
	cleanup := errors.New("DNS restoration failed")
	for _, tc := range []struct {
		result, cleanup error
		want            bool
	}{
		{exit, nil, true},
		{exit, cleanup, false},
		{nil, cleanup, false},
		{nil, nil, false},
		{errors.New("startup error"), nil, false},
	} {
		got := disconnectedReply(withTunCleanupError(tc.result, tc.cleanup))
		if got.Retryable != tc.want || got.Event != "disconnected" {
			t.Fatalf("invalid retry decision: %+v", got)
		}
		if tc.cleanup != nil && !strings.Contains(got.Message, tc.cleanup.Error()) {
			t.Fatal("lost cleanup error")
		}
	}
}

func TestRuntimeSnapshotSharingViolationPreservesState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot")
	if err := os.WriteFile(path, []byte("3"), 0600); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	proxyErr := restoreProxySnapshot(path, func(*uint32) (uint32, error) { t.Error("proxy accessed while locked"); return 0, nil })
	dnsErr := restoreLegacyDNS(t.Context(), path)
	windows.CloseHandle(h)
	if proxyErr == nil || dnsErr == nil {
		t.Fatalf("sharing violation not surfaced: proxy=%v dns=%v", proxyErr, dnsErr)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "3" {
		t.Fatalf("snapshot was lost: %v", err)
	}
}

func TestInstallBundledComponentFromDir(t *testing.T) {
	payload := []byte("verified-bundled-wintun")
	sum := fmt.Sprintf("%x", sha256.Sum256(payload))
	comp := component{
		file:        "wintun.dll",
		fileDigest:  sum,
		licenseDest: "LICENSE-wintun.txt",
	}

	t.Run("missing", func(t *testing.T) {
		ok, err := installBundledComponentFromDir(t.TempDir(), t.TempDir(), comp)
		if err != nil || ok {
			t.Fatalf("expected missing bundled component to fall back: ok=%t err=%v", ok, err)
		}
	})

	t.Run("valid", func(t *testing.T) {
		src, dst := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(src, comp.file), payload, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, comp.licenseDest), []byte("wintun license"), 0600); err != nil {
			t.Fatal(err)
		}
		ok, err := installBundledComponentFromDir(src, dst, comp)
		if err != nil || !ok {
			t.Fatalf("expected bundled component install: ok=%t err=%v", ok, err)
		}
		if !installed(dst, comp) {
			t.Fatal("bundled component not verified in destination")
		}
		if got, err := os.ReadFile(filepath.Join(dst, comp.licenseDest)); err != nil || string(got) != "wintun license" {
			t.Fatalf("license not copied: %v", err)
		}
	})

	t.Run("tampered", func(t *testing.T) {
		src, dst := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(src, comp.file), []byte("tampered"), 0600); err != nil {
			t.Fatal(err)
		}
		ok, err := installBundledComponentFromDir(src, dst, comp)
		if err == nil || ok || installed(dst, comp) {
			t.Fatalf("accepted tampered bundled component: ok=%t err=%v", ok, err)
		}
	})
}
