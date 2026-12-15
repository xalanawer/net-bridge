// SPDX-License-Identifier: GPL-3.0-or-later

//go:build netbridge_integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func loadLocalIntegrationConfig() (config, error) {
	if _, err := os.Stat("client.local.json"); err == nil {
		return loadConfig("client.local.json")
	}
	if cache, err := os.UserCacheDir(); err == nil && cache != "" {
		appCfg := filepath.Join(cache, "NetBridge", "client.json")
		if _, statErr := os.Stat(appCfg); statErr == nil {
			return loadConfig(appCfg)
		}
	}
	return loadConfig("client.local.json")
}

func TestGlobalTransportBeforeElevation(t *testing.T) {
	c, err := loadLocalIntegrationConfig()
	if err != nil {
		t.Fatal(err)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(cache, "NetBridge")
	toolsDirectory := filepath.Join(work, "tools")
	if !installed(toolsDirectory, singBox) || !installed(toolsDirectory, wintun) {
		t.Skip("sing-box and Wintun must be staged first")
	}
	a := controller{work: work, preset: loadProxyPreset(work)}
	c = a.effectiveConfig(c)
	c.DNSDomains += "\ncloudcode-pa.googleapis.com"
	binary := filepath.Join(toolsDirectory, singBox.file)
	for _, ipv6 := range []bool{false, true} {
		settings, err := c.tunnelConfig(0, ipv6)
		if err != nil {
			t.Fatal(err)
		}
		checkCtx, cancelCheck := context.WithTimeout(t.Context(), 10*time.Second)
		check := exec.CommandContext(checkCtx, binary, "check", "-c", "stdin")
		check.Dir = toolsDirectory
		check.Stdin = bytes.NewReader(settings)
		err = check.Run()
		cancelCheck()
		clear(settings)
		if err != nil {
			t.Fatalf("TUN configuration (IPv6=%t): %v", ipv6, err)
		}
	}

	httpListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpListener.Close()
	socksListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksListener.Close()
	compatListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer compatListener.Close()
	c.HTTPPort = httpListener.Addr().(*net.TCPAddr).Port
	c.SOCKSPort = socksListener.Addr().(*net.TCPAddr).Port
	compatPort := compatListener.Addr().(*net.TCPAddr).Port
	compatListener.Close()
	socksListener.Close()
	httpListener.Close()
	settings, err := c.tunnelConfigWithAntigravity(0, false, compatPort)
	if err != nil {
		t.Fatal(err)
	}
	var settingsWithoutTUN map[string]any
	if err := json.Unmarshal(settings, &settingsWithoutTUN); err != nil {
		t.Fatal(err)
	}
	inbounds := settingsWithoutTUN["inbounds"].([]any)
	// Exercise the actual proxy configuration without creating a TUN.
	if len(inbounds) != 4 {
		t.Fatalf("expected HTTP, SOCKS5, TUN and Antigravity inbounds, got %d", len(inbounds))
	}
	settingsWithoutTUN["inbounds"] = append(inbounds[:2], inbounds[3])
	// An existing system TUN can return its own synthetic address for OAuth.
	// Use a local HTTPS origin and DNS server to verify the direct route in isolation.
	oauth := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer oauth.Close()
	oauthPort := oauth.Listener.Addr().(*net.TCPAddr).Port
	settingsWithoutTUN["route"].(map[string]any)["auto_detect_interface"] = false
	servers := settingsWithoutTUN["dns"].(map[string]any)["servers"].([]any)
	for i, entry := range servers {
		if entry.(map[string]any)["tag"] == networkDNSTag {
			servers[i] = map[string]any{
				"tag": networkDNSTag, "type": "udp", "server": "127.0.0.1", "server_port": serveTunnelTestDNS(t, "127.0.0.1", false),
			}
			break
		}
	}
	settings, err = json.Marshal(settingsWithoutTUN)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "-c", "stdin", "--disable-color")
	cmd.Dir = toolsDirectory
	cmd.Stdin = bytes.NewReader(settings)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NEW_CONSOLE}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exits := make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		exits <- fmt.Errorf("sing-box exited: %v", cmd.Wait())
		close(exits)
		close(exited)
	}()
	defer func() { cancel(); <-exited }()
	child, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	err = windows.AssignProcessToJobObject(job, child)
	windows.CloseHandle(child)
	if err != nil {
		t.Fatal(err)
	}
	for _, proxy := range []struct {
		scheme string
		port   int
	}{{"http", c.HTTPPort}, {"socks5h", c.SOCKSPort}} {
		if err := waitPort(ctx, proxy.port, exits); err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"chatgpt.com", "gemini.google.com"} {
			curl := exec.CommandContext(ctx, "curl.exe", "--noproxy", "", "--proxy", proxy.scheme+"://"+loopback(proxy.port),
				"--output", "NUL", "--write-out", "%{http_code}", "-sS", "https://"+host+"/")
			if output, err := curl.CombinedOutput(); err != nil || len(output) != 3 || (output[0] != '2' && output[0] != '3') {
				t.Fatalf("%s via %s: %v: %s", host, proxy.scheme, err, output)
			} else {
				t.Logf("%s via %s: HTTP %s", host, proxy.scheme, output)
			}
		}
	}
	if err := waitPort(ctx, compatPort, exits); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		url        string
		tlsFixture bool
		accountAPI bool
	}{
		{url: "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", accountAPI: true},
		{url: "https://cloudcode-pa.googleapis.com/"},
		{url: "https://oauth2.googleapis.com/"},
		{url: "https://direct-fixture.example.test:" + fmt.Sprint(oauthPort) + "/", tlsFixture: true},
	} {
		args := []string{"--noproxy", "", "--proxy", "http://" + loopback(compatPort),
			"--output", "NUL", "--write-out", "%{http_code}", "-sS", tc.url}
		if tc.tlsFixture {
			args = append(args, "--insecure") // The isolated HTTPS origin has a test certificate.
		}
		if tc.accountAPI {
			args = append(args, "-H", "Content-Type: application/json", "--data-binary", "{}")
		}
		curl := exec.CommandContext(ctx, "curl.exe", args...)
		output, err := curl.CombinedOutput()
		if err != nil || len(output) != 3 || output[0] < '2' || output[0] > '4' || (tc.tlsFixture && string(output) != "204") {
			t.Fatalf("Antigravity proxy to %s: %v: %s", tc.url, err, output)
		}
		t.Logf("Antigravity proxy to %s: HTTP %s", tc.url, output)
	}
	cancel()
	<-exited
	if localProxyReady(c.HTTPPort) || localProxyReady(c.SOCKSPort) || localProxyReady(compatPort) {
		t.Fatal("proxy remained reachable after sing-box stopped")
	}
}

func TestHysteriaUDP(t *testing.T) {
	checkHysteriaUDP(t, defaultHysteriaPreset)
}

func TestSelfHostedRelayLive(t *testing.T) {
	raw := os.Getenv("NETBRIDGE_SELFHOST_TEST_PROFILE")
	if raw == "" {
		t.Skip("set NETBRIDGE_SELFHOST_TEST_PROFILE for an isolated relay test")
	}
	var server hysteriaProfile
	if err := json.Unmarshal([]byte(raw), &server); err != nil {
		t.Fatal("invalid Self-Hosted test profile")
	}
	c, err := loadLocalIntegrationConfig()
	if err != nil {
		t.Fatal(err)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	toolsDirectory := filepath.Join(cache, "NetBridge", "tools")
	c = configWithAccess(c, managedAccess{
		Server: server, DNSDomains: c.DNSDomains, ProxyDomains: selfHostedProxyDomains(c),
	})
	binary := filepath.Join(toolsDirectory, singBox.file)
	for _, ipv6 := range []bool{false, true} {
		settings, err := c.tunnelConfig(0, ipv6)
		if err != nil {
			t.Fatal(err)
		}
		checkCtx, cancelCheck := context.WithTimeout(t.Context(), 10*time.Second)
		check := exec.CommandContext(checkCtx, binary, "check", "-c", "stdin")
		check.Dir = toolsDirectory
		check.Stdin = bytes.NewReader(settings)
		err = check.Run()
		cancelCheck()
		clear(settings)
		if err != nil {
			t.Fatalf("Self-Hosted TUN configuration (IPv6=%t): %v", ipv6, err)
		}
	}
	if err := probeSelfHost(t.Context(), c, toolsDirectory); err != nil {
		t.Fatal("relay connection failed")
	}
	t.Log("guest key passed DNS and HTTPS over Hysteria 2")
	checkUDPRelay(t, c, toolsDirectory, server.Server)
}

func TestDiscordHysteriaUDP(t *testing.T) {
	c, err := loadLocalIntegrationConfig()
	if err != nil {
		t.Fatal(err)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(cache, "NetBridge")
	c.loadHysteriaProfiles(work)
	if c.DiscordUDP == nil || c.UDP == nil {
		t.Skip("both Hysteria profiles are required")
	}
	c.HTTPSProxy = loadProxyPreset(work)
	c.UDPEnabled = true
	settings, err := c.tunnelConfig(0, false)
	if err != nil {
		t.Fatal(err)
	}
	var routes struct {
		Route struct {
			Rules []struct {
				ProcessName []string `json:"process_name"`
				Network     string   `json:"network"`
				Outbound    string   `json:"outbound"`
			} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(settings, &routes); err != nil {
		t.Fatal(err)
	}
	discordRoutes := 0
	for _, rule := range routes.Route.Rules {
		if rule.Outbound == discordUDPTag {
			if rule.Network != "udp" || !slices.Contains(rule.ProcessName, "Discord.exe") {
				t.Fatal("dedicated UDP relay has a rule outside the Discord processes")
			}
			discordRoutes++
		}
	}
	if discordRoutes != 1 {
		t.Fatalf("expected one dedicated Discord UDP rule, got %d", discordRoutes)
	}
	checkHysteriaUDP(t, discordHysteriaPreset)
}

func checkHysteriaUDP(t *testing.T, preset string) {
	t.Helper()
	c, err := loadLocalIntegrationConfig()
	if err != nil {
		t.Fatal(err)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(cache, "NetBridge")
	toolsDirectory := filepath.Join(work, "tools")
	c.HTTPSProxy = loadProxyPreset(work)
	c.UDP = loadHysteriaPreset(work, preset)
	if c.UDP == nil || !installed(toolsDirectory, singBox) {
		t.Skip("Hysteria credentials and sing-box are required")
	}
	c.UDPEnabled = true
	checkUDPRelay(t, c, toolsDirectory, c.UDP.Server)
}

func checkUDPRelay(t *testing.T, c config, toolsDirectory, serverIP string) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	settings, err := c.tunnelConfig(port, false)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(settings)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(toolsDirectory, singBox.file), "run", "-c", "stdin", "--disable-color")
	cmd.Dir = toolsDirectory
	cmd.Stdin = bytes.NewReader(settings)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exits := make(chan error, 1)
	go func() { exits <- cmd.Wait(); close(exits) }()
	defer func() { cancel(); <-exits }()
	if err := waitPort(ctx, port, exits); err != nil {
		t.Fatal(err)
	}
	if c.localSecret != "" {
		c.SOCKSPort = port
		if err := verifyUDPRelay(ctx, c); err != nil {
			t.Fatalf("protected UDP health check: %v", err)
		}
		c.localSecret = ""
		if err := verifyUDPRelay(ctx, c); err == nil {
			t.Fatal("protected proxy accepted anonymous check")
		}
		return
	}
	control, err := net.DialTimeout("tcp4", loopback(port), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	control.SetDeadline(time.Now().Add(5 * time.Second))
	control.Write([]byte{5, 1, 0})
	method := make([]byte, 2)
	if _, err := io.ReadFull(control, method); err != nil || !bytes.Equal(method, []byte{5, 0}) {
		t.Fatalf("SOCKS negotiation: %v, %x", err, method)
	}
	control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	association := make([]byte, 10)
	if _, err := io.ReadFull(control, association); err != nil || !bytes.Equal(association[:4], []byte{5, 0, 0, 1}) {
		t.Fatalf("SOCKS UDP association: %v, %x", err, association[:4])
	}
	relay := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(association[8:]))}
	udp, err := net.DialUDP("udp4", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(7 * time.Second))
	const host = "stun.cloudflare.com"
	query := []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}
	var transaction [12]byte
	if _, err := rand.Read(transaction[:]); err != nil {
		t.Fatal(err)
	}
	query = append(query, transaction[:]...)
	packet := append([]byte{0, 0, 0, 3, byte(len(host))}, host...)
	packet = binary.BigEndian.AppendUint16(packet, 3478)
	if _, err := udp.Write(append(packet, query...)); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2048)
	n, err := udp.Read(reply)
	if err != nil {
		t.Fatal("STUN through Hysteria 2: ", err)
	}
	assertSTUNEgress(t, reply[:n], transaction, serverIP)
	t.Log("Cloudflare STUN confirmed UDP egress from the VPS")
}

// Validate the SOCKS5 datagram, binding success, transaction and mapped address.
// A transaction ID alone is also present in a STUN error response.
func assertSTUNEgress(t *testing.T, reply []byte, transaction [12]byte, serverIP string) {
	t.Helper()
	if err := validateSTUNEgress(reply, transaction, serverIP); err != nil {
		t.Fatal(err)
	}
}

func validateSTUNEgress(reply []byte, transaction [12]byte, serverIP string) error {
	n := len(reply)
	if n < 5 || !bytes.Equal(reply[:3], []byte{0, 0, 0}) {
		return fmt.Errorf("invalid SOCKS5 UDP header")
	}
	var pos int
	switch reply[3] {
	case 1:
		pos = 10
	case 3:
		pos = 7 + int(reply[4])
	case 4:
		pos = 22
	default:
		return fmt.Errorf("unexpected SOCKS5 UDP address type")
	}
	if pos+20 > n || binary.BigEndian.Uint16(reply[pos-2:]) != 3478 ||
		binary.BigEndian.Uint16(reply[pos:]) != 0x0101 ||
		int(binary.BigEndian.Uint16(reply[pos+2:])) != n-pos-20 ||
		binary.BigEndian.Uint32(reply[pos+4:]) != 0x2112a442 ||
		!bytes.Equal(reply[pos+8:pos+20], transaction[:]) {
		return fmt.Errorf("expected a matching STUN binding success response")
	}
	for pos += 20; pos+4 <= n; {
		kind := binary.BigEndian.Uint16(reply[pos:])
		length := int(binary.BigEndian.Uint16(reply[pos+2:]))
		pos += 4
		if pos+length > n {
			break
		}
		if kind == 0x0020 && length == 8 && reply[pos+1] == 1 {
			ip := binary.BigEndian.Uint32(reply[pos+4:]) ^ 0x2112a442
			addr := net.IP(binary.BigEndian.AppendUint32(nil, ip)).String()
			if addr != serverIP {
				return fmt.Errorf("UDP source is different from the VPS")
			}
			return nil
		}
		pos += (length + 3) &^ 3
	}
	return fmt.Errorf("no IPv4 XOR-MAPPED-ADDRESS in STUN response")
}

func TestSTUNResponseValidation(t *testing.T) {
	const address = "192.0.2.3"
	tx := [12]byte{1, 2, 3}
	packet := []byte{0, 0, 0, 1, 192, 0, 2, 1, 0x0d, 0x96, 1, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42}
	packet = append(packet, tx[:]...)
	packet = append(packet, 0, 32, 0, 8, 0, 1, 1, 1)
	packet = binary.BigEndian.AppendUint32(packet, 0xc0000203^0x2112a442)
	if err := validateSTUNEgress(packet, tx, address); err != nil {
		t.Fatal(err)
	}
	for n := range len(packet) {
		if validateSTUNEgress(packet[:n], tx, address) == nil {
			t.Fatalf("accepted truncated STUN packet of %d bytes", n)
		}
	}
	for _, i := range []int{2, 3, 8, 10, 13, 14, 18, 31, 33, 35, 41} {
		bad := slices.Clone(packet)
		bad[i] ^= 1
		if validateSTUNEgress(bad, tx, address) == nil {
			t.Fatalf("accepted invalid STUN packet at byte %d", i)
		}
	}
}
