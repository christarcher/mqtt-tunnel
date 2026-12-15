package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"example.com/mqttproxy/internal/secure"
	"example.com/mqttproxy/internal/tunnel"
	"github.com/hashicorp/yamux"
)

type Agent struct {
	cfg          Config
	identity     secure.Identity
	broker       tunnel.BrokerConfig
	session      atomic.Pointer[yamux.Session]
	slots        chan struct{}
	opening      chan struct{}
	httpConns    chan net.Conn
	httpListener *channelListener
}

func New(cfg Config) (*Agent, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	identity, err := secure.Derive(cfg.Password)
	if err != nil {
		return nil, err
	}
	b, err := cfg.BrokerConfig()
	if err != nil {
		return nil, err
	}
	if cfg.NoEncryption {
		slog.Warn("plaintext tunnel: payload is visible; peer authentication and integrity remain enabled")
	}
	if cfg.SkipVerify {
		slog.Warn("MQTT TLS certificate verification disabled")
	}
	cfg.Password, cfg.MQTTPassword = "", ""
	a := &Agent{cfg: cfg, identity: identity, broker: b, slots: make(chan struct{}, cfg.MaxStreams), opening: make(chan struct{}, cfg.MaxStreams)}
	if cfg.Role == "edge" {
		a.httpConns = make(chan net.Conn, cfg.MaxStreams)
		a.httpListener = &channelListener{conns: a.httpConns, closed: make(chan struct{})}
	}
	return a, nil
}
func (a *Agent) muxConfig() *yamux.Config {
	c := yamux.DefaultConfig()
	c.AcceptBacklog = a.cfg.MaxStreams
	c.MaxStreamWindowSize = uint32(a.cfg.StreamWindow)
	c.KeepAliveInterval = 15 * time.Second
	c.ConnectionWriteTimeout = 30 * time.Second
	c.StreamOpenTimeout = time.Duration(a.cfg.DialSeconds) * time.Second
	c.StreamCloseTimeout = time.Duration(a.cfg.IdleSeconds) * time.Second
	return c
}
func (a *Agent) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var listeners []net.Listener
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()
	if a.cfg.Role == "edge" && a.cfg.SOCKS != "" {
		l, err := net.Listen("tcp", a.cfg.SOCKS)
		if err != nil {
			return err
		}
		listeners = append(listeners, l)
		a.httpListener.addr = l.Addr()
		go a.serveHTTP(ctx, a.httpListener)
		go a.serveListener(ctx, l)
	}
	backoff := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := a.connected(ctx)
		if ctx.Err() != nil {
			break
		}
		slog.Warn("tunnel disconnected; old streams are not resumed", "error", err)
		if time.Since(started) > 30*time.Second {
			backoff = time.Second
		}
		timer := time.NewTimer(backoff + time.Duration(rand.Int63n(int64(backoff/2))))
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
		backoff = min(backoff*2, 15*time.Second)
	}
	return nil
}
func (a *Agent) connected(ctx context.Context) error {
	b, err := tunnel.Connect(ctx, a.broker)
	if err != nil {
		return err
	}
	defer b.Close()
	if a.cfg.Role == "exit" {
		slog.Info("ready", "role", "exit")
		var wg sync.WaitGroup
		defer wg.Wait()
		defer b.Close()
		for {
			raw, err := b.Accept(ctx)
			if err != nil {
				return err
			}
			wg.Add(1)
			go func() { defer wg.Done(); a.serveTunnel(ctx, raw) }()
		}
	}
	raw, err := b.Dial()
	if err != nil {
		return err
	}
	defer raw.Close()
	hctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.DialSeconds)*time.Second)
	channel, err := secure.Handshake(hctx, raw, a.identity, true, a.cfg.NoEncryption)
	cancel()
	if err != nil {
		return err
	}
	session, err := yamux.Client(channel, a.muxConfig())
	if err != nil {
		return err
	}
	defer session.Close()
	a.session.Store(session)
	defer a.session.Store(nil)
	slog.Info("ready", "role", "edge", "socks", a.cfg.SOCKS)
	// The exit must never create reverse streams in this protocol.
	go func() {
		if s, e := session.AcceptStream(); e == nil {
			s.Close()
			session.Close()
		}
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-session.CloseChan():
		return errors.New("multiplexer closed")
	case <-b.Done():
		return net.ErrClosed
	}
}
func (a *Agent) serveTunnel(ctx context.Context, raw *tunnel.Conn) {
	ctx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	defer raw.Close()
	hctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.DialSeconds)*time.Second)
	channel, err := secure.Handshake(hctx, raw, a.identity, false, a.cfg.NoEncryption)
	cancel()
	if err != nil {
		slog.Debug("authentication failed", "error", err)
		return
	}
	s, err := yamux.Server(channel, a.muxConfig())
	if err != nil {
		return
	}
	defer s.Close()
	for {
		stream, err := s.AcceptStream()
		if err != nil {
			return
		}
		if s.NumStreams() > 2*a.cfg.MaxStreams {
			return
		}
		select {
		case a.slots <- struct{}{}:
			go func() { defer func() { <-a.slots }(); a.exitStream(ctx, stream) }()
		default:
			stream.Close()
		}
	}
}
func (a *Agent) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, errors.New("only TCP is supported")
	}
	if len(address) > 512 {
		return nil, errors.New("target too long")
	}
	session := a.session.Load()
	if session == nil {
		return nil, errors.New("tunnel unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.DialSeconds)*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case a.opening <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	type opened struct {
		stream *yamux.Stream
		err    error
	}
	ready := make(chan opened)
	// yamux OpenStream has no context API. Bound outstanding calls, and close
	// late results without tearing down unrelated streams in the session.
	go func() {
		defer func() { <-a.opening }()
		s, err := session.OpenStream()
		select {
		case ready <- opened{s, err}:
		case <-ctx.Done():
			if s != nil {
				s.Close()
			}
		}
	}()
	var result opened
	select {
	case result = <-ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	s, err := result.stream, result.err
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { s.SetDeadline(time.Now()) })
	buf := make([]byte, 3+len(address))
	buf[0] = 1
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(address)))
	copy(buf[3:], address)
	if _, err = s.Write(buf); err == nil {
		var status [1]byte
		_, err = io.ReadFull(s, status[:])
		if err == nil && status[0] != 0 {
			err = fmt.Errorf("exit refused target (status %d)", status[0])
		}
	}
	if !stop() || ctx.Err() != nil {
		err = ctx.Err()
		if err == nil {
			err = context.Canceled
		}
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	s.SetDeadline(time.Time{})
	return &streamConn{Stream: s}, nil
}

// Yamux Close is a write-half close. net.Conn.Close must also wake blocked reads.
type streamConn struct{ *yamux.Stream }

func (s *streamConn) Read(p []byte) (int, error) {
	n, err := s.Stream.Read(p)
	if errors.Is(err, io.EOF) && s.Session().IsClosed() {
		err = net.ErrClosed
	}
	return n, err
}
func (s *streamConn) CloseWrite() error { return s.Stream.Close() }
func (s *streamConn) Close() error      { s.SetDeadline(time.Now()); return s.Stream.Close() }
func (a *Agent) exitStream(ctx context.Context, s *yamux.Stream) {
	c := &streamConn{s}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Duration(a.cfg.DialSeconds) * time.Second))
	var hdr [3]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 1 {
		return
	}
	size := int(binary.BigEndian.Uint16(hdr[1:]))
	if size < 1 || size > 512 {
		return
	}
	target := make([]byte, size)
	if _, err := io.ReadFull(c, target); err != nil {
		return
	}
	dctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.DialSeconds)*time.Second)
	remote, err := a.dialTarget(dctx, string(target))
	cancel()
	if err != nil {
		slog.Debug("exit dial failed", "target", string(target), "error", err)
		c.Write([]byte{1})
		return
	}
	defer remote.Close()
	if _, err = c.Write([]byte{0}); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	relay(ctx, c, c, remote, time.Duration(a.cfg.IdleSeconds)*time.Second)
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32"),
}

func publicIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
func (a *Agent) dialTarget(ctx context.Context, address string) (net.Conn, error) {
	host, p, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, errors.New("invalid target")
	}
	if port, err := strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid target port")
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("empty DNS answer")
	}
	// Validate every answer, then dial the literal IP: no DNS-rebinding TOCTOU.
	for _, ip := range ips {
		if !a.cfg.AllowPrivate && !publicIP(ip) {
			return nil, errors.New("non-public target blocked")
		}
	}
	// Prefer IPv4 here; all approved answers are tried under a bounded deadline.
	var ordered []net.IP
	for _, ip := range ips {
		if ip.To4() != nil {
			ordered = append(ordered, ip)
		}
	}
	for _, ip := range ips {
		if ip.To4() == nil {
			ordered = append(ordered, ip)
		}
	}
	for _, ip := range ordered {
		d := net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
		c, e := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), p))
		if e == nil {
			return c, nil
		}
		err = e
	}
	return nil, err
}
func relay(ctx context.Context, left net.Conn, reader io.Reader, right net.Conn, idle time.Duration) {
	var active atomic.Int64
	active.Store(time.Now().UnixNano())
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		ticker := time.NewTicker(min(idle, time.Second))
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				left.Close()
				right.Close()
				return
			case <-ticker.C:
				if time.Since(time.Unix(0, active.Load())) >= idle {
					left.Close()
					right.Close()
					return
				}
			}
		}
	}()
	done := make(chan error, 2)
	copyOne := func(dst net.Conn, src io.Reader) {
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				active.Store(time.Now().UnixNano())
				if _, e := dst.Write(buf[:n]); e != nil {
					done <- e
					return
				}
				active.Store(time.Now().UnixNano())
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					if half, ok := dst.(interface{ CloseWrite() error }); ok {
						err = half.CloseWrite()
					} else {
						err = dst.Close()
					}
				}
				done <- err
				return
			}
		}
	}
	go copyOne(right, reader)
	go copyOne(left, right)
	if err := <-done; err != nil {
		left.Close()
		right.Close()
	}
	<-done
}
