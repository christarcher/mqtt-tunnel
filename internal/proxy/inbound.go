package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// inboundConn owns one accepted connection and its concurrency slot. It reads
// through a bufio.Reader so protocol detection can peek the first byte and
// hand the same buffered stream to either the SOCKS5 or HTTP handler.
type inboundConn struct {
	net.Conn
	r     *bufio.Reader
	slots chan struct{}
	once  sync.Once
}

func (c *inboundConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *inboundConn) Close() error {
	c.once.Do(func() { <-c.slots })
	return c.Conn.Close()
}
func (c *inboundConn) CloseWrite() error {
	if tcp, ok := c.Conn.(*net.TCPConn); ok {
		return tcp.CloseWrite()
	}
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// channelListener adapts a channel of already-accepted connections to
// http.Server, so SOCKS5 and HTTP can share a single TCP listener.
type channelListener struct {
	conns  chan net.Conn
	addr   net.Addr
	closed chan struct{}
	once   sync.Once
}

func (l *channelListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *channelListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}
func (l *channelListener) Addr() net.Addr { return l.addr }

type requestBody struct {
	io.ReadCloser
	control *http.ResponseController
	idle    time.Duration
}

func (b *requestBody) Read(p []byte) (int, error) {
	b.control.SetReadDeadline(time.Now().Add(b.idle))
	return b.ReadCloser.Read(p)
}

func (a *Agent) serveListener(ctx context.Context, l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case a.slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		r := bufio.NewReader(c)
		ic := &inboundConn{Conn: c, r: r, slots: a.slots}
		go a.dispatch(ctx, ic)
	}
}

// dispatch peeks one byte to distinguish SOCKS5 (0x05) from HTTP proxy
// traffic, matching xray-core's mixed inbound behavior.
func (a *Agent) dispatch(ctx context.Context, c *inboundConn) {
	c.SetReadDeadline(time.Now().Add(time.Duration(a.cfg.DialSeconds) * time.Second))
	first, err := c.r.Peek(1)
	if err != nil {
		c.Close()
		return
	}
	if first[0] == 5 {
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
		defer c.Close()
		a.socks(ctx, c, c.r)
		return
	}
	c.SetReadDeadline(time.Time{})
	select {
	case a.httpConns <- c:
	case <-a.httpListener.closed:
		c.Close()
	case <-ctx.Done():
		c.Close()
	}
}

func (a *Agent) socks(ctx context.Context, c net.Conn, r *bufio.Reader) {
	c.SetDeadline(time.Now().Add(time.Duration(a.cfg.DialSeconds) * time.Second))
	var greeting [2]byte
	if _, err := io.ReadFull(r, greeting[:]); err != nil || greeting[0] != 5 || greeting[1] == 0 {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return
	}
	noauth := false
	for _, m := range methods {
		if m == 0 {
			noauth = true
		}
	}
	if !noauth {
		c.Write([]byte{5, 255})
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	reply := func(code byte) { c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	var req [4]byte
	if _, err := io.ReadFull(r, req[:]); err != nil || req[0] != 5 || req[2] != 0 {
		return
	}
	if req[1] != 1 {
		reply(7)
		return
	}
	var host string
	switch req[3] {
	case 1:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 4:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 3:
		n, err := r.ReadByte()
		if err != nil || n == 0 {
			return
		}
		b := make([]byte, int(n))
		if _, err = io.ReadFull(r, b); err != nil {
			return
		}
		host = string(b)
	default:
		reply(8)
		return
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p[:]))))
	remote, err := a.Dial(ctx, "tcp", target)
	if err != nil {
		slog.Debug("socks dial failed", "target", target, "error", err)
		reply(5)
		return
	}
	defer remote.Close()
	reply(0)
	c.SetDeadline(time.Time{})
	relay(ctx, c, r, remote, time.Duration(a.cfg.IdleSeconds)*time.Second)
}

func stripHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, k := range strings.Split(v, ",") {
			h.Del(strings.TrimSpace(k))
		}
	}
	for _, k := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(k)
	}
}

type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) Read(b []byte) (int, error) {
	c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	return c.Conn.Read(b)
}
func (c *idleConn) Write(b []byte) (int, error) {
	c.Conn.SetWriteDeadline(time.Now().Add(c.idle))
	return c.Conn.Write(b)
}

func (a *Agent) serveHTTP(ctx context.Context, l net.Listener) {
	transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := a.Dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &idleConn{c, time.Duration(a.cfg.IdleSeconds) * time.Second}, nil
	}, MaxIdleConns: 16, MaxIdleConnsPerHost: 4, MaxConnsPerHost: a.cfg.MaxStreams, IdleConnTimeout: 60 * time.Second, ResponseHeaderTimeout: 30 * time.Second, ExpectContinueTimeout: time.Second, DisableCompression: true}
	defer transport.CloseIdleConnections()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		control := http.NewResponseController(w)
		idle := time.Duration(a.cfg.IdleSeconds) * time.Second
		control.SetWriteDeadline(time.Now().Add(idle))
		if r.Method == http.MethodConnect {
			if _, _, err := net.SplitHostPort(r.Host); err != nil {
				http.Error(w, "CONNECT requires host:port", 400)
				return
			}
			remote, err := a.Dial(r.Context(), "tcp", r.Host)
			if err != nil {
				http.Error(w, "target unavailable", 502)
				return
			}
			defer remote.Close()
			c, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			if _, err = fmt.Fprint(rw, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				return
			}
			if err = rw.Flush(); err != nil {
				return
			}
			c.SetDeadline(time.Time{})
			relay(ctx, c, rw.Reader, remote, time.Duration(a.cfg.IdleSeconds)*time.Second)
			return
		}
		if r.URL.Scheme != "http" || r.URL.Host == "" || r.URL.User != nil {
			http.Error(w, "absolute http URL required; use CONNECT for HTTPS", 400)
			return
		}
		if r.Header.Get("Upgrade") != "" {
			http.Error(w, "use SOCKS5 or CONNECT for protocol upgrades", 501)
			return
		}
		out := r.Clone(r.Context())
		out.RequestURI = ""
		out.Host = out.URL.Host
		if r.Body != nil && r.Body != http.NoBody {
			out.Body = &requestBody{r.Body, control, idle}
		}
		stripHop(out.Header)
		resp, err := transport.RoundTrip(out)
		if err != nil {
			http.Error(w, "upstream request failed", 502)
			return
		}
		defer resp.Body.Close()
		stripHop(resp.Header)
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		if err := control.Flush(); err != nil {
			return
		}
		// Flush each chunk so long-lived streaming responses are not buffered locally.
		buf := make([]byte, 32*1024)
		for {
			n, e := resp.Body.Read(buf)
			if n > 0 {
				control.SetWriteDeadline(time.Now().Add(idle))
				if _, err = w.Write(buf[:n]); err != nil {
					return
				}
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}
			if e != nil {
				if e != io.EOF {
					panic(http.ErrAbortHandler)
				}
				return
			}
		}
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Duration(a.cfg.IdleSeconds) * time.Second, MaxHeaderBytes: 32 * 1024, BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	server.Serve(l)
}
