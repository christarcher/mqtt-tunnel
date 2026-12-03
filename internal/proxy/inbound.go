package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type boundedListener struct {
	net.Listener
	slots chan struct{}
}

func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &countedConn{Conn: c, release: func() { <-l.slots }}, nil
		default:
			c.Close()
		}
	}
}

type countedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *countedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}
func (c *countedConn) CloseWrite() error {
	return c.Conn.(*net.TCPConn).CloseWrite()
}

type requestBody struct {
	io.ReadCloser
	control *http.ResponseController
	idle    time.Duration
}

func (b *requestBody) Read(p []byte) (int, error) {
	b.control.SetReadDeadline(time.Now().Add(b.idle))
	return b.ReadCloser.Read(p)
}

func (a *Agent) serveListener(ctx context.Context, l net.Listener, kind string) {
	if kind == "http" {
		a.serveHTTP(ctx, l)
		return
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case a.slots <- struct{}{}:
			go func() {
				defer func() { <-a.slots }()
				defer c.Close()
				stop := context.AfterFunc(ctx, func() { c.Close() })
				defer stop()
				a.socks(ctx, c)
			}()
		default:
			c.Close()
		}
	}
}
func (a *Agent) socks(ctx context.Context, c net.Conn) {
	c.SetDeadline(time.Now().Add(time.Duration(a.cfg.DialSeconds) * time.Second))
	r := bufio.NewReader(c)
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
	remote, err := a.Dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p[:])))))
	if err != nil {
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
		select {
		case a.slots <- struct{}{}:
			defer func() { <-a.slots }()
		default:
			http.Error(w, "proxy capacity reached", 503)
			return
		}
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
	server.Serve(&boundedListener{Listener: l, slots: make(chan struct{}, a.cfg.MaxStreams)})
}
