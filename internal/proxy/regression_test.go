package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"example.com/mqttproxy/internal/secure"
	"github.com/hashicorp/yamux"
)

func TestHTTPResponseBoundaries(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	password, _ := secure.NewUUID()
	ec, xc := DefaultConfig("edge"), DefaultConfig("exit")
	ec.Password, xc.Password = password, password
	ec.MQTTUser, xc.MQTTUser = "test-user", "test-user"
	ec.MQTTPassword, xc.MQTTPassword = "mqtt-test-password", "mqtt-test-password"
	addr := freeAddr(t)
	b := broker(t, addr)
	defer b.Close()
	ec.Broker, xc.Broker = "tcp://"+addr, "tcp://"+addr
	ec.SOCKS, ec.HTTP = "", freeAddr(t)
	xc.AllowPrivate = true
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/truncated" {
			c, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
			rw.Flush()
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	}))
	defer web.Close()
	_, port, _ := net.SplitHostPort(web.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	xc.AllowedPorts = []int{p}
	edge, err := New(ec)
	if err != nil {
		t.Fatal(err)
	}
	exit, err := New(xc)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { done <- exit.Run(ctx) }()
	go func() { done <- edge.Run(ctx) }()
	defer func() {
		cancel()
		for range 2 {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(5 * time.Second):
				t.Error("agent shutdown timed out")
			}
		}
	}()
	waitFor(t, func() bool { return edge.session.Load() != nil })
	proxyURL, _ := url.Parse("http://" + ec.HTTP)
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	t.Run("truncated_chunked_response", func(t *testing.T) {
		resp, err := client.Get(web.URL + "/truncated")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if !errors.Is(err, io.ErrUnexpectedEOF) || string(body) != "hello" {
			t.Fatalf("body=%q error=%v", body, err)
		}
	})
	t.Run("streaming_headers_before_body", func(t *testing.T) {
		resp, err := client.Get(web.URL + "/events")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	})
}

func TestDialCancellationDuringStreamOpen(t *testing.T) {
	left, right := net.Pipe()
	cfg := yamux.DefaultConfig()
	cfg.AcceptBacklog = 1
	cfg.EnableKeepAlive = false
	cfg.StreamOpenTimeout = 5 * time.Second
	cfg.LogOutput = io.Discard
	client, err := yamux.Client(left, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := yamux.Server(right, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if _, err := client.OpenStream(); err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: Config{DialSeconds: 5}, opening: make(chan struct{}, 1)}
	a.session.Store(client)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		c, err := a.Dial(ctx, "tcp", "localhost:80")
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Dial ignored cancellation")
	}
	if len(a.opening) != 1 {
		t.Fatal("blocked open not accounted for")
	}
	client.Close()
	waitFor(t, func() bool { return len(a.opening) == 0 })
}
