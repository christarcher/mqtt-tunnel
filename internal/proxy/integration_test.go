package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/mqttproxy/internal/secure"
	"example.com/mqttproxy/internal/tunnel"
	mqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}
func broker(t *testing.T, addr string) *mqtt.Server {
	t.Helper()
	s := mqtt.New(&mqtt.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if e := s.AddHook(new(auth.Hook), &auth.Options{Ledger: &auth.Ledger{Users: auth.Users{
		"test-user": {Password: "mqtt-test-password", ACL: auth.Filters{"#": auth.ReadWrite}},
	}}}); e != nil {
		t.Fatal(e)
	}
	if e := s.AddListener(listeners.NewTCP(listeners.Config{ID: "test", Address: addr})); e != nil {
		t.Fatal(e)
	}
	if e := s.Serve(); e != nil {
		t.Fatal(e)
	}
	return s
}
func waitFor(t *testing.T, fn func() bool) {
	t.Helper()
	deadline := time.After(20 * time.Second)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if fn() {
			return
		}
		select {
		case <-deadline:
			t.Fatal("condition timeout")
		case <-tick.C:
		}
	}
}
func socksDial(addr, target string) (*net.TCPConn, error) {
	c0, e := net.DialTimeout("tcp", addr, 3*time.Second)
	if e != nil {
		return nil, e
	}
	c := c0.(*net.TCPConn)
	fail := func(err error) (*net.TCPConn, error) { c.Close(); return nil, err }
	c.SetDeadline(time.Now().Add(15 * time.Second))
	c.Write([]byte{5, 1, 0})
	var auth [2]byte
	if _, e = io.ReadFull(c, auth[:]); e != nil {
		return fail(e)
	}
	if auth != [2]byte{5, 0} {
		return fail(fmt.Errorf("SOCKS auth %v", auth))
	}
	host, p, e := net.SplitHostPort(target)
	if e != nil {
		return fail(e)
	}
	port, _ := strconv.Atoi(p)
	request := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	request = binary.BigEndian.AppendUint16(request, uint16(port))
	c.Write(request)
	var reply [10]byte
	if _, e = io.ReadFull(c, reply[:]); e != nil {
		return fail(e)
	}
	if reply[1] != 0 {
		return fail(fmt.Errorf("SOCKS failure %d", reply[1]))
	}
	return c, nil
}
func TestIntegration(t *testing.T) {
	for _, plain := range []bool{false, true} {
		t.Run(fmt.Sprintf("plaintext=%t", plain), func(t *testing.T) { runIntegration(t, plain) })
	}
}

func runIntegration(t *testing.T, plain bool) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	password, err := secure.NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	ec, xc := DefaultConfig("edge"), DefaultConfig("exit")
	ec.Password, xc.Password = password, password
	ec.NoEncryption, xc.NoEncryption = plain, plain
	ec.MQTTUser, xc.MQTTUser = "test-user", "test-user"
	ec.MQTTPassword, xc.MQTTPassword = "mqtt-test-password", "mqtt-test-password"
	addr := freeAddr(t)
	b := broker(t, addr)
	defer func() { b.Close() }()
	ec.Broker = "tcp://" + addr
	xc.Broker = ec.Broker
	ec.SOCKS = freeAddr(t)
	xc.AllowPrivate = true
	echo, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	hash, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer hash.Close()
	stalled, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer stalled.Close()
	go func() {
		c, err := stalled.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.(*net.TCPConn).SetReadBuffer(1024)
		<-ctx.Done()
	}()
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c); c.(*net.TCPConn).CloseWrite() }()
		}
	}()
	go func() {
		for {
			c, e := hash.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				h := sha256.New()
				io.Copy(h, c)
				c.Write(h.Sum(nil))
				c.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credentials leaked")
		}
		w.Write([]byte("verified web response"))
	})
	web := httptest.NewServer(handler)
	defer web.Close()
	https := httptest.NewTLSServer(handler)
	defer https.Close()
	refused := freeAddr(t)
	edge, e := New(ec)
	if e != nil {
		t.Fatal(e)
	}
	exit, e := New(xc)
	if e != nil {
		t.Fatal(e)
	}
	runDone := make(chan error, 2)
	go func() { runDone <- exit.Run(ctx) }()
	go func() { runDone <- edge.Run(ctx) }()
	defer func() {
		cancel()
		for i := 0; i < 2; i++ {
			select {
			case e := <-runDone:
				if e != nil {
					t.Error(e)
				}
			case <-time.After(10 * time.Second):
				t.Error("agent shutdown hung")
			}
		}
	}()
	waitFor(t, func() bool { return edge.session.Load() != nil })
	transfer := func(target string, size int, pause bool) error {
		c, e := socksDial(ec.SOCKS, target)
		if e != nil {
			return e
		}
		defer c.Close()
		payload := make([]byte, size)
		rand.Read(payload)
		expected := payload
		if target == hash.Addr().String() {
			h := sha256.Sum256(payload)
			expected = h[:]
		}
		writer := make(chan error, 1)
		go func() {
			_, e := c.Write(payload)
			if e == nil {
				e = c.CloseWrite()
			}
			writer <- e
		}()
		if pause {
			time.Sleep(200 * time.Millisecond)
		}
		got, e := io.ReadAll(c)
		if e != nil {
			return e
		}
		if e = <-writer; e != nil {
			return e
		}
		if !bytes.Equal(got, expected) {
			return fmt.Errorf("byte mismatch: got %d expected %d", len(got), len(expected))
		}
		return nil
	}
	t.Run("8MiB_binary_echo", func(t *testing.T) {
		if e := transfer(echo.Addr().String(), 8*1024*1024, false); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("half_close_SHA256_after_EOF", func(t *testing.T) {
		if e := transfer(hash.Addr().String(), 1024*1024, false); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("slow_reader_and_parallel_isolation", func(t *testing.T) {
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if e := transfer(echo.Addr().String(), 2*1024*1024, i == 0); e != nil {
					t.Error(e)
				}
			}(i)
		}
		wg.Wait()
	})
	t.Run("80_concurrent_connections", func(t *testing.T) {
		var wg sync.WaitGroup
		for i := 0; i < 80; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if e := transfer(echo.Addr().String(), 16*1024, false); e != nil {
					t.Error(e)
				}
			}()
		}
		wg.Wait()
	})
	t.Run("HTTP_forward_and_HTTPS_CONNECT_on_mixed_port", func(t *testing.T) {
		proxyURL, _ := url.Parse("http://" + ec.SOCKS)
		tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), ProxyConnectHeader: http.Header{"Proxy-Authorization": {"Basic dGVzdDp0ZXN0"}}, TLSClientConfig: &tls.Config{RootCAs: https.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
		for _, target := range []string{web.URL, https.URL} {
			req, _ := http.NewRequest("GET", target, nil)
			if target == web.URL {
				req.Header.Set("Proxy-Authorization", "Basic dGVzdDp0ZXN0")
			}
			resp, e := client.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			body, e := io.ReadAll(resp.Body)
			resp.Body.Close()
			if e != nil || string(body) != "verified web response" {
				t.Fatalf("body=%q err=%v", body, e)
			}
		}
	})
	t.Run("HTTPS_via_SOCKS5", func(t *testing.T) {
		raw, e := socksDial(ec.SOCKS, https.Listener.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		tlsConn := tls.Client(raw, &tls.Config{ServerName: "example.com", RootCAs: https.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
		defer tlsConn.Close()
		tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
		if e := tlsConn.Handshake(); e != nil {
			t.Fatal(e)
		}
		if _, e := fmt.Fprintf(tlsConn, "GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"); e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(tlsConn)
		if e != nil || !strings.Contains(string(body), "verified web response") {
			t.Fatalf("body=%q err=%v", body, e)
		}
	})
	t.Run("CONNECT_preserves_prefetched_data_and_half_close", func(t *testing.T) {
		raw, err := net.Dial("tcp", ec.SOCKS)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(5 * time.Second))
		payload := "early application bytes"
		fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n%s", echo.Addr(), echo.Addr(), payload)
		r := bufio.NewReader(raw)
		resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 {
			t.Fatal(resp.Status)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(r, got); err != nil || string(got) != payload {
			t.Fatalf("%q %v", got, err)
		}
		raw.(*net.TCPConn).CloseWrite()
		if b, err := io.ReadAll(r); err != nil || len(b) != 0 {
			t.Fatalf("%q %v", b, err)
		}
	})
	t.Run("stalled_stream_does_not_block_another", func(t *testing.T) {
		c, err := edge.Dial(ctx, "tcp", stalled.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		writer := make(chan error, 1)
		go func() { _, err := c.Write(make([]byte, 32*1024*1024)); writer <- err }()
		select {
		case err := <-writer:
			t.Fatalf("expected stream window backpressure, got %v", err)
		case <-time.After(200 * time.Millisecond):
		}
		if err := transfer(echo.Addr().String(), 65536, false); err != nil {
			t.Fatal(err)
		}
		c.Close()
		select {
		case <-writer:
		case <-time.After(time.Second):
			t.Fatal("blocked writer leaked")
		}
	})
	t.Run("domain_target_resolved_at_exit", func(t *testing.T) {
		_, port, _ := net.SplitHostPort(echo.Addr().String())
		if err := transfer(net.JoinHostPort("localhost", port), 65536, false); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("target_refusal", func(t *testing.T) {
		c, e := socksDial(ec.SOCKS, refused)
		if e == nil {
			c.Close()
			t.Fatal("refused target accepted")
		}
	})
	t.Run("UDP_explicitly_rejected", func(t *testing.T) {
		c, e := net.Dial("tcp", ec.SOCKS)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write([]byte{5, 1, 0})
		var b [2]byte
		io.ReadFull(c, b[:])
		c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
		var r [10]byte
		_, e = io.ReadFull(c, r[:])
		if e != nil || r[1] != 7 {
			t.Fatalf("%v %v", r, e)
		}
	})
	for _, mismatch := range []string{"UUID", "encryption_mode"} {
		t.Run("wrong_"+mismatch+"_rejected", func(t *testing.T) {
			identity, err := secure.Derive(ec.Password)
			if err != nil {
				t.Fatal(err)
			}
			mode := plain
			if mismatch == "UUID" {
				identity.PSK[0] ^= 1
			} else {
				mode = !plain
			}
			bc, _ := ec.BrokerConfig()
			bus, err := tunnel.Connect(ctx, bc)
			if err != nil {
				t.Fatal(err)
			}
			defer bus.Close()
			raw, err := bus.Dial()
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			hctx, stop := context.WithTimeout(ctx, 3*time.Second)
			defer stop()
			if _, err = secure.Handshake(hctx, raw, identity, true, mode); err == nil {
				t.Fatal("unauthorized peer accepted")
			}
			if hctx.Err() != nil {
				t.Fatal("timeout is not evidence of authentication rejection")
			}
		})
	}
	t.Run("MQTT_password_required", func(t *testing.T) {
		for _, password := range []string{"", "incorrect"} {
			bc, _ := ec.BrokerConfig()
			bc.Password = password
			bus, err := tunnel.Connect(ctx, bc)
			if err == nil {
				bus.Close()
				t.Fatal("incorrect MQTT credential accepted")
			}
		}
	})
	t.Run("broker_restart_new_tunnel_old_stream_closed", func(t *testing.T) {
		old := edge.session.Load()
		c, e := socksDial(ec.SOCKS, echo.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		b.Close()
		c.SetReadDeadline(time.Now().Add(4 * time.Second))
		_, e = c.Read(make([]byte, 1))
		if e == nil {
			t.Fatal("old stream survived")
		}
		if ne, ok := e.(net.Error); ok && ne.Timeout() {
			t.Fatal("old stream was not promptly closed")
		}
		b = broker(t, addr)
		waitFor(t, func() bool { s := edge.session.Load(); return s != nil && s != old })
		if e := transfer(echo.Addr().String(), 65536, false); e != nil {
			t.Fatal(e)
		}
	})
}
func TestEgressPolicy(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1", "224.0.0.1", "64:ff9b::7f00:1"} {
		if publicIP(net.ParseIP(ip)) {
			t.Errorf("allowed %s", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !publicIP(net.ParseIP(ip)) {
			t.Errorf("blocked %s", ip)
		}
	}
	a := &Agent{cfg: Config{}}
	if _, e := a.dialTarget(context.Background(), "127.0.0.1:443"); e == nil {
		t.Fatal("loopback allowed")
	}
	if _, e := a.dialTarget(context.Background(), "1.1.1.1:0"); e == nil {
		t.Fatal("invalid port allowed")
	}
}
