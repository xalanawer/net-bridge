// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed server/selfhost/install.py server/selfhost/*.service
var selfHostFiles embed.FS
var embeddedSNI []byte
var embeddedSNIHash string

const (
	installerJSONBegin = "__NETBRIDGE_JSON_BEGIN__"
	installerJSONEnd   = "__NETBRIDGE_JSON_END__"
)

type selfHostRequest struct {
	GuestAction, Guest string
	GuestExpiresDays   int
	GuestMaxUpMbps     int
	GuestMaxDownMbps   int
	OpenFirewall       bool
	InstallSNI         bool
	IP                 string `json:"ip"`
	SSHPort            int    `json:"sshPort"`
	RelayPort          int    `json:"relayPort"`
	User               string `json:"user"`
	Password           string `json:"password"`
	PrivateKey         string `json:"privateKey"`
	Passphrase         string `json:"passphrase"`
	Fingerprint        string `json:"fingerprint"`
	Confirm            string `json:"confirm"`
}

func (request selfHostRequest) address() (string, error) {
	ip, err := publicServerIP(request.IP)
	if err != nil {
		return "", err
	}
	if request.SSHPort < 1 || request.SSHPort > 65535 {
		return "", errors.New("укажите порт SSH от 1 до 65535")
	}
	return net.JoinHostPort(ip, strconv.Itoa(request.SSHPort)), nil
}

func selfHostFingerprint(ctx context.Context, request selfHostRequest) (string, error) {
	address, err := request.address()
	if err != nil {
		return "", err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(dialCtx, "tcp", address)
	if err != nil {
		return "", fmt.Errorf("не удалось открыть SSH: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	var fingerprint string
	_, _, _, err = ssh.NewClientConn(conn, address, &ssh.ClientConfig{
		User: "root",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			return errors.New("host key retrieved")
		},
	})
	if fingerprint == "" {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("не удалось получить ключ хоста SSH: %w", err)
	}
	return fingerprint, nil
}

type selfHostProfiles struct {
	SNIFailed           bool            `json:"sniFailed,omitempty"`
	Owner               hysteriaProfile `json:"owner"`
	Friend              hysteriaProfile `json:"friend"`
	ManualFirewall      bool            `json:"manualFirewall"`
	CertificateNotAfter string          `json:"certificateNotAfter,omitempty"`
	ExpiresAt           string          `json:"expiresAt,omitempty"`
}

type selfHostInstallation struct {
	Kind                string `json:"kind"`
	IP                  string `json:"ip"`
	Port                int    `json:"port"`
	CertificateSHA256   string `json:"certificateSha256"`
	CertificateNotAfter string `json:"certificateNotAfter,omitempty"`
}

// extractFramedJSON extracts JSON enclosed between __NETBRIDGE_JSON_BEGIN__ and
// __NETBRIDGE_JSON_END__ sentinels (surviving noisy SSH MOTD/shell profile output),
// falling back to the raw trimmed payload for backwards compatibility.
func extractFramedJSON(raw []byte) []byte {
	s := string(raw)
	if start := strings.LastIndex(s, installerJSONBegin); start >= 0 {
		rest := s[start+len(installerJSONBegin):]
		if end := strings.Index(rest, installerJSONEnd); end >= 0 {
			return []byte(strings.TrimSpace(rest[:end]))
		}
	}
	return bytes.TrimSpace(raw)
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func readSelfHostInstallation(request selfHostRequest, response []byte) (selfHostInstallation, error) {
	ip, err := publicServerIP(request.IP)
	if err != nil {
		return selfHostInstallation{}, err
	}
	var installed selfHostInstallation
	if json.Unmarshal(extractFramedJSON(response), &installed) != nil || installed.IP != ip ||
		(installed.Kind != "new" && installed.Kind != "legacy" && installed.Kind != "managed" && installed.Kind != "pending") {
		return selfHostInstallation{}, errors.New("VPS не подтвердил состояние установки NetBridge")
	}
	if (installed.Kind == "managed" || installed.Kind == "pending") && (installed.Port < 1 || installed.Port > 65535 ||
		!isHexSHA256(installed.CertificateSHA256)) {
		return selfHostInstallation{}, errors.New("VPS вернул неполные данные установленного NetBridge")
	}
	return installed, nil
}

func isPasswordPrompt(question string) bool {
	q := strings.ToLower(strings.TrimSpace(question))
	return strings.Contains(q, "password") || strings.Contains(q, "парол")
}

func runSelfHostCommand(ctx context.Context, request selfHostRequest, action, certificateHash string) ([]byte, error) {
	address, err := request.address()
	if err != nil {
		return nil, err
	}
	request.IP, _ = publicServerIP(request.IP)
	request.User = strings.TrimSpace(request.User)
	if request.User == "" || len(request.User) > 64 || request.RelayPort < 1 || request.RelayPort > 65535 {
		return nil, errors.New("укажите пользователя SSH и порт UDP от 1 до 65535")
	}
	if !strings.HasPrefix(request.Fingerprint, "SHA256:") {
		return nil, errors.New("подтвердите отпечаток ключа хоста SSH")
	}
	var authMethods []ssh.AuthMethod
	switch {
	case request.PrivateKey != "" && len(request.PrivateKey) <= 64<<10:
		keyBytes := []byte(request.PrivateKey)
		defer clear(keyBytes)
		var signer ssh.Signer
		if request.Passphrase != "" {
			passBytes := []byte(request.Passphrase)
			defer clear(passBytes)
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, passBytes)
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			return nil, errors.New("не удалось открыть закрытый SSH-ключ OpenSSH. Проверьте формат и парольную фразу")
		}
		authMethods = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	case request.PrivateKey == "" && request.Password != "" && len(request.Password) <= 1024:
		password := request.Password
		rounds := 0
		authMethods = []ssh.AuthMethod{
			ssh.Password(password),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
				if len(questions) == 0 {
					return nil, nil
				}
				rounds++
				if rounds > 1 || len(questions) > 1 || len(echos) != 1 || echos[0] || !isPasswordPrompt(questions[0]) {
					return nil, errors.New("сервер SSH запросил нестандартную интерактивную проверку")
				}
				return []string{password}, nil
			}),
		}
	default:
		return nil, errors.New("укажите пароль SSH или закрытый ключ OpenSSH")
	}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть SSH: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	link, channels, requests, err := ssh.NewClientConn(conn, address, &ssh.ClientConfig{
		User: request.User, Auth: authMethods,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != request.Fingerprint {
				return errors.New("отпечаток ключа хоста SSH отличается от подтверждённого")
			}
			return nil
		},
	})
	if err != nil {
		return nil, fmt.Errorf("не удалось войти по SSH: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(link, channels, requests)
	defer client.Close()

	// Periodic SSH keepalive detects silent dead TCP links well before the 5m context deadline.
	keepaliveDone := make(chan struct{})
	defer close(keepaliveDone)
	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-keepaliveDone:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				kaTimer := time.AfterFunc(15*time.Second, func() { _ = client.Close() })
				_, _, kaErr := client.SendRequest("keepalive@openssh.com", true, nil)
				kaTimer.Stop()
				if kaErr != nil {
					_ = client.Close()
					return
				}
			}
		}
	}()

	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()

	units := map[string]string{}
	for _, name := range []string{"netbridge-selfhost.service", "netbridge-selfhost-dns.service"} {
		file, err := selfHostFiles.ReadFile("server/selfhost/" + name)
		if err != nil {
			return nil, err
		}
		units[name] = string(file)
	}
	paramMap := map[string]any{
		"ip": request.IP, "port": request.RelayPort, "units": units,
		"guest": request.Guest, "openFirewall": request.OpenFirewall, "action": action, "certificateSha256": certificateHash, "confirm": request.Confirm,
	}
	if request.InstallSNI && (action == "install" || action == "attach" || action == "reinstall") {
		if len(embeddedSNI) == 0 || len(embeddedSNIHash) != 64 {
			return nil, errors.New("в сборке отсутствует SNI-релей")
		}
		const unit = "netbridge-selfhost-sni.service"
		service, err := selfHostFiles.ReadFile("server/selfhost/" + unit)
		if err != nil {
			return nil, err
		}
		units[unit] = string(service)
		paramMap["sniPayload"] = embeddedSNI
		paramMap["sniHash"] = embeddedSNIHash
	}
	if action == "issue" {
		paramMap["expiresDays"] = request.GuestExpiresDays
		if request.GuestMaxUpMbps > 0 {
			paramMap["maxUpMbps"] = request.GuestMaxUpMbps
		}
		if request.GuestMaxDownMbps > 0 {
			paramMap["maxDownMbps"] = request.GuestMaxDownMbps
		}
	}
	installer, err := selfHostFiles.ReadFile("server/selfhost/install.py")
	if err != nil {
		return nil, err
	}
	// Keep the scheduled worker independent of credentials and SSH input.
	if action == "issue" && request.GuestExpiresDays > 0 {
		paramMap["expiryWorker"] = base64.StdEncoding.EncodeToString(installer)
	}
	params, err := json.Marshal(paramMap)
	if err != nil {
		return nil, err
	}
	source := strings.Replace(string(installer), "__NETBRIDGE_REQUEST__", base64.StdEncoding.EncodeToString(params), 1)
	session.Stdin = strings.NewReader(source)
	var stderr limitedInstallerOutput
	session.Stderr = &stderr
	var stdout limitedInstallerOutput
	session.Stdout = &stdout
	command := "python3 -"
	if request.User != "root" {
		command = "sudo -n python3 -"
	}
	if err := session.Run(command); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		detail := sanitizeErrorDetail(strings.TrimSpace(stderr.String()))
		if detail == "" {
			detail = err.Error()
		}
		return nil, fmt.Errorf("операция на VPS: %s", detail)
	}
	return extractFramedJSON(stdout.Bytes()), nil
}

func readSelfHostProfiles(request selfHostRequest, response []byte) (profiles selfHostProfiles, err error) {
	ip, err := publicServerIP(request.IP)
	if err != nil {
		return profiles, err
	}
	if request.RelayPort < 1 || request.RelayPort > 65535 {
		return profiles, errors.New("укажите порт UDP от 1 до 65535")
	}
	if err := json.Unmarshal(extractFramedJSON(response), &profiles); err != nil {
		return profiles, errors.New("VPS не вернул профили NetBridge")
	}
	prefix := "friend:"
	if request.GuestAction == "issue" && guestNamePattern.MatchString(request.Guest) {
		prefix = "guest-" + request.Guest + ":"
		if request.GuestExpiresDays > 0 && profiles.ExpiresAt == "" {
			return profiles, errors.New("VPS не подтвердил срок гостевого ключа")
		}
	}
	if profiles.Owner.Server != ip || profiles.Friend.Server != ip ||
		profiles.Owner.Port != request.RelayPort || profiles.Friend.Port != request.RelayPort ||
		profiles.Owner.Certificate == "" || profiles.Owner.Certificate != profiles.Friend.Certificate ||
		!strings.HasPrefix(profiles.Owner.Password, "owner:") || !strings.HasPrefix(profiles.Friend.Password, prefix) {
		return profiles, errors.New("VPS вернул профили для другого подключения")
	}
	return profiles, nil
}

const maxInstallerOutputBytes = 64 << 10

// limitedInstallerOutput retains the trailing 64 KiB so noisy SSH MOTDs or
// verbose tool logs never truncate the final framed JSON reply or traceback.
type limitedInstallerOutput struct {
	data []byte
}

func (output *limitedInstallerOutput) Write(p []byte) (int, error) {
	n := len(p)
	if n >= maxInstallerOutputBytes {
		output.data = append(output.data[:0], p[n-maxInstallerOutputBytes:]...)
		return n, nil
	}
	if overflow := len(output.data) + n - maxInstallerOutputBytes; overflow > 0 {
		copy(output.data, output.data[overflow:])
		output.data = output.data[:len(output.data)-overflow]
	}
	output.data = append(output.data, p...)
	return n, nil
}

func (output *limitedInstallerOutput) Bytes() []byte {
	return output.data
}

func (output *limitedInstallerOutput) String() string {
	return string(output.data)
}
