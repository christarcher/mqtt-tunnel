package secure

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/flynn/noise"
)

func testIdentity(t *testing.T) Identity {
	t.Helper()
	password, err := NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	id, err := Derive(password)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func handshakePair(t *testing.T, id Identity, plain bool) (*Conn, *Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	type result struct {
		c   *Conn
		err error
	}
	server := make(chan result, 1)
	go func() { c, err := Handshake(ctx, b, id, false, plain); server <- result{c, err} }()
	client, err := Handshake(ctx, a, id, true, plain)
	if err != nil {
		t.Fatal(err)
	}
	r := <-server
	if r.err != nil {
		t.Fatal(r.err)
	}
	client.SetDeadline(time.Now().Add(5 * time.Second))
	r.c.SetDeadline(time.Now().Add(5 * time.Second))
	return client, r.c
}

func TestHandshakeAndDuplex(t *testing.T) {
	for _, plain := range []bool{false, true} {
		t.Run(fmt.Sprintf("plaintext=%t", plain), func(t *testing.T) {
			id := testIdentity(t)
			a, b := handshakePair(t, id, plain)
			other, _ := handshakePair(t, id, plain)
			if a.tx.UnsafeKey() == other.tx.UnsafeKey() || a.tx.UnsafeKey() == a.rx.UnsafeKey() {
				t.Fatal("session or direction keys were reused")
			}
			payload := bytes.Repeat([]byte("payload with binary\x00\xff"), 10000)
			done := make(chan error, 2)
			go func() { _, err := a.Write(payload); done <- err }()
			go func() { _, err := b.Write(payload); done <- err }()
			for _, c := range []*Conn{a, b} {
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("duplex mismatch: %v", err)
				}
			}
			for range 2 {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestHandshakeRejectsMismatch(t *testing.T) {
	for _, mismatch := range []string{"password", "mode", "prefix"} {
		t.Run(mismatch, func(t *testing.T) {
			id, peer := testIdentity(t), Identity{}
			peer = id
			plain := false
			switch mismatch {
			case "password":
				peer.PSK[0] ^= 1
			case "mode":
				plain = true
			case "prefix":
				peer.Prefix += "other"
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := Handshake(ctx, b, peer, false, plain); done <- err }()
			_, clientErr := Handshake(ctx, a, id, true, false)
			serverErr := <-done
			if clientErr == nil || serverErr == nil || ctx.Err() != nil {
				t.Fatalf("rejection failed: client=%v server=%v context=%v", clientErr, serverErr, ctx.Err())
			}
		})
	}
}

func TestHandshakeCancellation(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	id := testIdentity(t)
	done := make(chan error, 1)
	go func() { _, err := Handshake(ctx, a, id, true, false); done <- err }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled handshake leaked")
	}
}

type memoryConn struct {
	net.Conn
	input  *bytes.Reader
	output bytes.Buffer
}

func (c *memoryConn) Read(p []byte) (int, error)  { return c.input.Read(p) }
func (c *memoryConn) Write(p []byte) (int, error) { return c.output.Write(p) }
func (c *memoryConn) Close() error                { return nil }

func recordConn(wire []byte, plain bool, nonce uint64) (*Conn, *memoryConn) {
	raw := &memoryConn{input: bytes.NewReader(wire)}
	suite := noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)
	key := [32]byte{1, 2, 3, 4}
	return &Conn{Conn: raw, plain: plain, tx: noise.UnsafeNewCipherState(suite, key, nonce),
		rx:       noise.UnsafeNewCipherState(suite, key, nonce),
		readWire: make([]byte, 2+maxRecord+tagSize), writeWire: make([]byte, 2+maxRecord+tagSize)}, raw
}

func TestRecordAuthentication(t *testing.T) {
	payload := []byte("visible-only-in-plaintext-mode")
	for _, plain := range []bool{false, true} {
		t.Run(fmt.Sprintf("plaintext=%t", plain), func(t *testing.T) {
			writer, raw := recordConn(nil, plain, 0)
			if _, err := writer.Write(payload); err != nil {
				t.Fatal(err)
			}
			packet := append([]byte(nil), raw.output.Bytes()...)
			if bytes.Contains(packet, payload) != plain {
				t.Fatal("incorrect payload confidentiality")
			}
			reader, _ := recordConn(packet, plain, 0)
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, payload) {
				t.Fatal("roundtrip", err)
			}
			for _, index := range []int{0, 1, 2, len(packet) - 1} {
				corrupt := append([]byte(nil), packet...)
				corrupt[index] ^= 1
				reader, _ := recordConn(corrupt, plain, 0)
				if n, err := reader.Read(got); err == nil || n != 0 {
					t.Fatal("tampered data delivered")
				}
			}
			reader, _ = recordConn(append(append([]byte(nil), packet...), packet...), plain, 0)
			if _, err := io.ReadFull(reader, got); err != nil {
				t.Fatal(err)
			}
			if n, err := reader.Read(got); err == nil || n != 0 {
				t.Fatal("replayed record delivered")
			}
			reader, _ = recordConn(packet, plain, 1)
			if n, err := reader.Read(got); err == nil || n != 0 {
				t.Fatal("out-of-order record delivered")
			}
			reader, _ = recordConn(packet[:len(packet)-1], plain, 0)
			if _, err := reader.Read(got); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatal("truncation not detected", err)
			}
		})
	}
}

func TestRecordRekey(t *testing.T) {
	for _, plain := range []bool{false, true} {
		writer, raw := recordConn(nil, plain, rekeyEvery-1)
		oldKey := writer.tx.UnsafeKey()
		for range 2 {
			if _, err := writer.Write([]byte("test")); err != nil {
				t.Fatal(err)
			}
		}
		if oldKey == writer.tx.UnsafeKey() {
			t.Fatal("no rekey")
		}
		reader, _ := recordConn(raw.output.Bytes(), plain, rekeyEvery-1)
		got := make([]byte, 8)
		if _, err := io.ReadFull(reader, got); err != nil || string(got) != "testtest" {
			t.Fatal("rekey mismatch", err)
		}
	}
}

func FuzzRecord(f *testing.F) {
	f.Add([]byte{0, 0}, false)
	f.Add([]byte{255, 255}, true)
	f.Fuzz(func(t *testing.T, wire []byte, plain bool) {
		reader, _ := recordConn(wire, plain, 0)
		var output [64]byte
		_, _ = reader.Read(output[:])
	})
}
