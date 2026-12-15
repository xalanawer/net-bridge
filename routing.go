// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

const connectivityCheckURL = "https://www.gstatic.com/generate_204"

const (
	healthUnknown  = ""
	healthOK       = "ok"
	healthDegraded = "degraded"
	healthError    = "error"
	healthDisabled = "disabled"
)

type connectionHealth struct {
	Adapter string `json:"adapter,omitempty"`
	DNS     string `json:"dns,omitempty"`
	TCP     string `json:"tcp,omitempty"`
	UDP     string `json:"udp,omitempty"`
	VPS     string `json:"vps,omitempty"`
}

func (h connectionHealth) degraded() bool {
	for _, s := range []string{h.Adapter, h.DNS, h.TCP, h.UDP, h.VPS} {
		if s == healthDegraded || s == healthError {
			return true
		}
	}
	return false
}

var proxyProbeURLs = []string{
	connectivityCheckURL,
	"https://example.com/",
	"https://example.net/",
}

func verifyProxy(ctx context.Context, c config) error {
	upstream := &url.URL{Scheme: "http", Host: loopback(c.HTTPPort)}
	if c.localSecret != "" {
		upstream.User = url.UserPassword("netbridge", c.localSecret)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(upstream)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	var lastErr error
	for _, target := range proxyProbeURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return err
			}
			continue
		}
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			return nil
		}
		lastErr = fmt.Errorf("%s вернул HTTP %d", req.URL.Hostname(), resp.StatusCode)
	}
	return lastErr
}

// verifyUDPRelay exercises SOCKS5 UDP ASSOCIATE through the active Hysteria 2
// outbound using a single RFC 5389 STUN Binding Request to stun.cloudflare.com:3478.
// Both Self-Hosted and Full VPS ACLs permit this probe destination.
func verifyUDPRelay(ctx context.Context, c config) error {
	if !c.UDPEnabled || c.SOCKSPort < 1024 || c.SOCKSPort > 65535 {
		return nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var dialer net.Dialer
	control, err := dialer.DialContext(probeCtx, "tcp4", loopback(c.SOCKSPort))
	if err != nil {
		return err
	}
	defer control.Close()
	stopControl := context.AfterFunc(probeCtx, func() { _ = control.Close() })
	defer stopControl()
	deadline, ok := probeCtx.Deadline()
	if !ok {
		deadline = time.Now().Add(4 * time.Second)
	}
	_ = control.SetDeadline(deadline)

	if c.localSecret != "" {
		if _, err := control.Write([]byte{5, 1, 2}); err != nil {
			return err
		}
		method := make([]byte, 2)
		if _, err := io.ReadFull(control, method); err != nil || !bytes.Equal(method, []byte{5, 2}) {
			return errors.New("SOCKS5 отказал в аутентификации UDP-проверки")
		}
		const user = "netbridge"
		pass := c.localSecret
		if len(pass) > 255 {
			return errors.New("неверный секрет локального SOCKS5")
		}
		auth := make([]byte, 0, 3+len(user)+len(pass))
		auth = append(auth, 1, byte(len(user)))
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		defer clear(auth)
		if _, err := control.Write(auth); err != nil {
			return err
		}
		authReply := make([]byte, 2)
		if _, err := io.ReadFull(control, authReply); err != nil || authReply[0] != 1 || authReply[1] != 0 {
			return errors.New("ошибка авторизации локального SOCKS5")
		}
	} else {
		if _, err := control.Write([]byte{5, 1, 0}); err != nil {
			return err
		}
		method := make([]byte, 2)
		if _, err := io.ReadFull(control, method); err != nil || !bytes.Equal(method, []byte{5, 0}) {
			return errors.New("SOCKS5 не принял проверку UDP")
		}
	}

	if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	assocHead := make([]byte, 4)
	if _, err := io.ReadFull(control, assocHead); err != nil || assocHead[0] != 5 || assocHead[1] != 0 || assocHead[2] != 0 {
		return errors.New("SOCKS5 не открыл UDP ASSOCIATE")
	}
	var skipLen int
	switch assocHead[3] {
	case 1:
		skipLen = 4
	case 4:
		skipLen = 16
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(control, l[:]); err != nil {
			return err
		}
		skipLen = int(l[0])
	default:
		return errors.New("неизвестный адрес SOCKS5 UDP")
	}
	tail := make([]byte, skipLen+2)
	if _, err := io.ReadFull(control, tail); err != nil {
		return err
	}
	relayPort := int(binary.BigEndian.Uint16(tail[skipLen:]))
	if relayPort == 0 {
		return errors.New("нулевой порт SOCKS5 UDP")
	}
	udp, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relayPort})
	if err != nil {
		return err
	}
	defer udp.Close()
	stopUDP := context.AfterFunc(probeCtx, func() { _ = udp.Close() })
	defer stopUDP()
	_ = udp.SetDeadline(deadline)

	const stunHost = "stun.cloudflare.com"
	const stunPort = 3478
	var tx [12]byte
	if _, err := rand.Read(tx[:]); err != nil {
		return err
	}
	query := make([]byte, 0, 20)
	query = append(query, 0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42)
	query = append(query, tx[:]...)

	packet := make([]byte, 0, 7+len(stunHost)+len(query))
	packet = append(packet, 0, 0, 0, 3, byte(len(stunHost)))
	packet = append(packet, stunHost...)
	packet = binary.BigEndian.AppendUint16(packet, stunPort)
	packet = append(packet, query...)
	if _, err := udp.Write(packet); err != nil {
		return err
	}

	reply := make([]byte, 1500)
	n, err := udp.Read(reply)
	if err != nil {
		return err
	}
	return validateSTUNBindingReply(reply[:n], tx, stunPort)
}

func validateSTUNBindingReply(reply []byte, tx [12]byte, expectedPort uint16) error {
	n := len(reply)
	if n < 5 || reply[0] != 0 || reply[1] != 0 || reply[2] != 0 {
		return errors.New("некорректный заголовок SOCKS5 UDP")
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
		return errors.New("некорректный тип адреса SOCKS5 UDP")
	}
	if pos+20 > n ||
		binary.BigEndian.Uint16(reply[pos-2:]) != expectedPort ||
		binary.BigEndian.Uint16(reply[pos:]) != 0x0101 ||
		int(binary.BigEndian.Uint16(reply[pos+2:])) != n-pos-20 ||
		binary.BigEndian.Uint32(reply[pos+4:]) != 0x2112a442 ||
		!bytes.Equal(reply[pos+8:pos+20], tx[:]) {
		return errors.New("некорректный ответ STUN через UDP-реле")
	}
	for pos += 20; pos+4 <= n; {
		kind := binary.BigEndian.Uint16(reply[pos:])
		length := int(binary.BigEndian.Uint16(reply[pos+2:]))
		pos += 4
		if pos+length > n {
			break
		}
		if kind == 0x0020 && length == 8 && reply[pos+1] == 1 {
			rawIP := binary.BigEndian.Uint32(reply[pos+4:]) ^ 0x2112a442
			addr := netip.AddrFrom4([4]byte{byte(rawIP >> 24), byte(rawIP >> 16), byte(rawIP >> 8), byte(rawIP)})
			if !isPublicUnicastIP(addr) {
				return errors.New("UDP-реле вернуло непубличный адрес выхода")
			}
			return nil
		}
		pos += (length + 3) &^ 3
	}
	return errors.New("ответ STUN не содержит публичный IPv4")
}
