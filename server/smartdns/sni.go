// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	helloLimit                = 64 << 10
	defaultSNIIdleTimeout     = 10 * time.Minute
	halfCloseTimeout          = 15 * time.Second
	initialWriteTimeout       = 5 * time.Second
	defaultMaxPerIP           = 64
	maxHappyEyeballsPerFamily = 4
)

type helloReader struct {
	net.Conn
	seen bytes.Buffer
}

func (s *helloReader) Read(p []byte) (int, error) {
	left := helloLimit - s.seen.Len()
	if left == 0 {
		return 0, errors.New("ClientHello limit reached")
	}
	n, err := s.Conn.Read(p[:min(len(p), left)])
	s.seen.Write(p[:n])
	return n, err
}

func (s *helloReader) Write([]byte) (int, error) {
	return 0, errors.New("ClientHello reader has no write channel")
}

var (
	errHello      = errors.New("ClientHello captured")
	errTLSVersion = errors.New("TLS version below 1.2 is not permitted")
)

func readHello(ctx context.Context, conn net.Conn) (string, []byte, error) {
	reader := &helloReader{Conn: conn}
	var name string
	inspector := tls.Server(reader, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			hasModernTLS := false
			for _, v := range hello.SupportedVersions {
				if v == tls.VersionTLS12 || v == tls.VersionTLS13 {
					hasModernTLS = true
					break
				}
			}
			if !hasModernTLS {
				return nil, errTLSVersion
			}
			name = canonicalHost(hello.ServerName)
			return nil, errHello
		},
	})
	err := inspector.HandshakeContext(ctx)
	if !errors.Is(err, errHello) {
		return "", nil, err
	}
	return name, reader.seen.Bytes(), nil
}

type sniRelay struct {
	ingress     *selfHostIngress
	routes      *atomic.Pointer[routes]
	resolver    *net.Resolver
	local       *atomic.Pointer[map[netip.Addr]bool]
	connections chan struct{}
	idleTimeout time.Duration
	maxPerIP    int
	shutdown    context.Context
	wg          *sync.WaitGroup
	metrics     *serverMetrics

	perIPMu sync.Mutex
	perIP   map[netip.Addr]int
}

func (s *sniRelay) localSet() map[netip.Addr]bool {
	if s.local == nil {
		return nil
	}
	if p := s.local.Load(); p != nil {
		return *p
	}
	return nil
}

func (s *sniRelay) acquirePerIP(peer netip.Addr) bool {
	peer = peer.Unmap()
	if peer.IsLoopback() {
		return true
	}
	limit := s.maxPerIP
	if limit <= 0 {
		limit = defaultMaxPerIP
	}
	s.perIPMu.Lock()
	defer s.perIPMu.Unlock()
	if s.perIP == nil {
		s.perIP = make(map[netip.Addr]int)
	}
	if s.perIP[peer] >= limit {
		return false
	}
	s.perIP[peer]++
	return true
}

func (s *sniRelay) releasePerIP(peer netip.Addr) {
	peer = peer.Unmap()
	if peer.IsLoopback() {
		return
	}
	s.perIPMu.Lock()
	defer s.perIPMu.Unlock()
	if s.perIP == nil {
		return
	}
	if n := s.perIP[peer]; n <= 1 {
		delete(s.perIP, peer)
	} else {
		s.perIP[peer] = n - 1
	}
}

func (s *sniRelay) accept(listener net.Listener) error {
	var backoff time.Duration
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff < time.Second {
				backoff = min(backoff*2, time.Second)
			}
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			conn.Close()
			continue
		}
		peer := tcpAddr.AddrPort().Addr().Unmap()
		if s.ingress == nil && !s.routes.Load().allowedClient(peer) {
			if s.metrics != nil {
				s.metrics.sniRejected.Add(1)
			}
			conn.Close()
			continue
		}
		if !s.acquirePerIP(peer) {
			if s.metrics != nil {
				s.metrics.sniPerIPRejected.Add(1)
			}
			conn.Close()
			continue
		}
		select {
		case s.connections <- struct{}{}:
			if s.metrics != nil {
				s.metrics.sniAccepted.Add(1)
				s.metrics.sniActive.Add(1)
			}
			if s.wg != nil {
				s.wg.Add(1)
			}
			go func() {
				if s.wg != nil {
					defer s.wg.Done()
				}
				if s.metrics != nil {
					defer s.metrics.sniActive.Add(-1)
				}
				defer s.releasePerIP(peer)
				defer func() { <-s.connections }()
				defer conn.Close()
				s.relay(conn)
			}()
		default:
			if s.metrics != nil {
				s.metrics.sniLimitRejected.Add(1)
			}
			s.releasePerIP(peer)
			conn.Close()
		}
	}
}

func (s *sniRelay) relay(conn net.Conn) {
	baseCtx := s.shutdown
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	client, ok := conn.(relayStream)
	if !ok {
		return
	}
	if s.ingress != nil {
		if client = s.ingress.authorize(baseCtx, conn); client == nil {
			return
		}
	}
	ctx, cancel := context.WithTimeout(baseCtx, 8*time.Second)
	defer cancel()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	host, initial, err := readHello(ctx, client)
	policy := s.routes.Load()
	if err != nil || (s.ingress != nil && !validHost(host)) || (s.ingress == nil && !policy.allowedHost(host)) {
		if s.metrics != nil {
			s.metrics.sniRejected.Add(1)
		}
		return
	}
	family := "ip"
	if s.ingress != nil {
		family = "ip4"
	}
	addresses, err := s.resolver.LookupNetIP(ctx, family, host+".")
	if err != nil {
		if s.metrics != nil {
			s.metrics.sniDialFailed.Add(1)
		}
		return
	}
	local := s.localSet()
	var targets []netip.Addr
	for _, address := range addresses {
		address = address.Unmap()
		if canRelayTo(address, policy, local) {
			targets = append(targets, address)
		}
	}
	if len(targets) == 0 {
		if s.metrics != nil {
			s.metrics.sniRejected.Add(1)
		}
		return
	}
	upstream := dialHappyEyeballs(ctx, targets)
	if upstream == nil {
		if s.metrics != nil {
			s.metrics.sniDialFailed.Add(1)
		}
		return
	}
	defer upstream.Close()
	timeout := s.idleTimeout
	if timeout <= 0 {
		timeout = defaultSNIIdleTimeout
	}
	clientTCP, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	upstreamTCP, ok := upstream.(*net.TCPConn)
	if !ok {
		return
	}
	_ = clientTCP.SetNoDelay(true)
	_ = clientTCP.SetKeepAlive(true)
	_ = clientTCP.SetKeepAlivePeriod(30 * time.Second)
	_ = upstreamTCP.SetNoDelay(true)
	_ = upstreamTCP.SetKeepAlive(true)
	_ = upstreamTCP.SetKeepAlivePeriod(30 * time.Second)
	_ = upstreamTCP.SetWriteDeadline(time.Now().Add(initialWriteTimeout))
	if _, err := upstreamTCP.Write(initial); err != nil {
		return
	}
	relayTLSWithContext(baseCtx, client, upstreamTCP, timeout)
}

func capHappyEyeballsTargets(targets []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(targets))
	var v4Count, v6Count int
	capped := make([]netip.Addr, 0, min(len(targets), maxHappyEyeballsPerFamily*2))
	for _, addr := range targets {
		addr = addr.Unmap()
		if _, dup := seen[addr]; dup {
			continue
		}
		if addr.Is4() {
			if v4Count >= maxHappyEyeballsPerFamily {
				continue
			}
			v4Count++
		} else {
			if v6Count >= maxHappyEyeballsPerFamily {
				continue
			}
			v6Count++
		}
		seen[addr] = struct{}{}
		capped = append(capped, addr)
	}
	return capped
}

func dialHappyEyeballs(ctx context.Context, targets []netip.Addr) net.Conn {
	dialer := net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	return raceDials(ctx, capHappyEyeballsTargets(targets), 250*time.Millisecond, dialer.DialContext)
}

func raceDials(ctx context.Context, targets []netip.Addr, delay time.Duration, dial func(context.Context, string, string) (net.Conn, error)) net.Conn {
	ordered := interleaveFamilies(targets)
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The receiver owns exactly one successful socket. A buffered channel
	// could strand a second open socket after an early winner returns.
	ch := make(chan net.Conn)
	started := 0
	for i, addr := range ordered {
		if i > 0 {
			timer := time.NewTimer(delay)
			select {
			case res := <-ch:
				timer.Stop()
				if res != nil {
					return res
				}
				started--
			case <-timer.C:
			case <-dialCtx.Done():
				timer.Stop()
				return nil
			}
		}
		started++
		go func(target netip.Addr) {
			c, err := dial(dialCtx, "tcp", netip.AddrPortFrom(target, 443).String())
			if err != nil {
				c = nil
			}
			select {
			case ch <- c:
			case <-dialCtx.Done():
				if c != nil {
					c.Close()
				}
			}
		}(addr)
	}
	for started > 0 {
		select {
		case res := <-ch:
			if res != nil {
				return res
			}
			started--
		case <-dialCtx.Done():
			return nil
		}
	}
	return nil
}

func interleaveFamilies(addrs []netip.Addr) []netip.Addr {
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	out := make([]netip.Addr, 0, len(addrs))
	for i := 0; i < len(v4) || i < len(v6); i++ {
		if i < len(v4) {
			out = append(out, v4[i])
		}
		if i < len(v6) {
			out = append(out, v6[i])
		}
	}
	return out
}

func canRelayTo(address netip.Addr, policy *routes, local map[netip.Addr]bool) bool {
	address = address.Unmap()
	return publicAddress(address) && !local[address] && address != policy.ip4 && address != policy.ip6
}

var sniCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32<<10)
		return &b
	},
}

func relayTLS(client, upstream *net.TCPConn) {
	relayTLSWithIdleTimeout(client, upstream, defaultSNIIdleTimeout)
}

func relayTLSWithIdleTimeout(client, upstream *net.TCPConn, idleTimeout time.Duration) {
	relayTLSWithContext(context.Background(), client, upstream, idleTimeout)
}

type relayStream interface {
	net.Conn
	CloseWrite() error
}

func relayTLSWithContext(ctx context.Context, client, upstream relayStream, idleTimeout time.Duration) {
	if ctx != nil && ctx.Err() != nil {
		return
	}
	if idleTimeout <= 0 {
		idleTimeout = defaultSNIIdleTimeout
	}
	now := time.Now()
	_ = client.SetDeadline(now.Add(idleTimeout))
	_ = upstream.SetDeadline(now.Add(idleTimeout))
	refresh := min(idleTimeout/4, 5*time.Second)
	grace := min(idleTimeout, halfCloseTimeout)

	var deadlineMu sync.Mutex
	var aborted bool
	var halfClosed bool
	var graceDeadline time.Time

	abortBoth := func() {
		deadlineMu.Lock()
		aborted = true
		past := time.Unix(1, 0)
		_ = client.SetDeadline(past)
		_ = upstream.SetDeadline(past)
		deadlineMu.Unlock()
	}
	bumpIdle := func() {
		deadlineMu.Lock()
		if !aborted && !halfClosed {
			deadline := time.Now().Add(idleTimeout)
			_ = client.SetDeadline(deadline)
			_ = upstream.SetDeadline(deadline)
		}
		deadlineMu.Unlock()
	}
	markHalfClose := func(dst, src relayStream) {
		deadlineMu.Lock()
		if !aborted {
			d := time.Now().Add(grace)
			if !halfClosed || d.Before(graceDeadline) {
				graceDeadline = d
			}
			halfClosed = true
			_ = dst.SetReadDeadline(graceDeadline)
			_ = src.SetWriteDeadline(graceDeadline)
		}
		deadlineMu.Unlock()
	}

	if ctx != nil {
		stop := context.AfterFunc(ctx, abortBoth)
		defer stop()
	}

	copyStream := func(dst, src relayStream) {
		bp := sniCopyBufPool.Get().(*[]byte)
		buf := *bp
		defer sniCopyBufPool.Put(bp)
		lastBump := time.Now()
		for {
			n, readErr := src.Read(buf)
			if n > 0 {
				if time.Since(lastBump) >= refresh {
					bumpIdle()
					lastBump = time.Now()
				}
				if _, writeErr := dst.Write(buf[:n]); writeErr != nil {
					// Peer write failed: force both halves to terminate immediately.
					abortBoth()
					return
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					_ = dst.CloseWrite()
					// Bound remaining half-closed lifetime (both reads and stalled writes).
					markHalfClose(dst, src)
				} else {
					abortBoth()
				}
				return
			}
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		copyStream(upstream, client)
	}()
	copyStream(client, upstream)
	<-done
}
