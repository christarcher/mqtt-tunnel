package tunnel

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestLossDuplicationReordering(t *testing.T) {
	ab, ba := make(chan []byte, 2048), make(chan []byte, 2048)
	done := make(chan struct{})
	defer close(done)
	a := newConn("a", func(p []byte) error {
		select {
		case ab <- p:
		case <-done:
		}
		return nil
	}, nil)
	b := newConn("b", func(p []byte) error {
		select {
		case ba <- p:
		case <-done:
		}
		return nil
	}, nil)
	defer a.Close()
	defer b.Close()
	var dropped, ackDropped atomic.Bool
	go func() {
		var held []byte
		for {
			select {
			case <-done:
				return
			case p := <-ab:
				if p[1] == kindData {
					seq := binary.BigEndian.Uint64(p[2:10])
					if seq == 1 && !dropped.Swap(true) {
						continue
					}
					if seq == 2 && held == nil {
						held = p
						continue
					}
					if seq == 3 && held != nil {
						b.receive(p)
						b.receive(held)
						held = nil
					}
				}
				b.receive(p)
				b.receive(p)
			}
		}
	}()
	go func() {
		for {
			select {
			case <-done:
				return
			case p := <-ba:
				if p[1] == kindAck && !ackDropped.Swap(true) {
					continue
				}
				a.receive(p)
			}
		}
	}()
	payload := make([]byte, 4*1024*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	a.SetDeadline(time.Now().Add(15 * time.Second))
	b.SetDeadline(time.Now().Add(15 * time.Second))
	writeErr := make(chan error, 1)
	go func() { _, err := a.Write(payload); writeErr <- err }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(b, got); err != nil {
		t.Fatal(err)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("corrupted stream")
	}
	if a.Stats.Retransmits.Load() == 0 || b.Stats.Duplicates.Load() == 0 {
		t.Fatal("fault injection was not exercised")
	}
}
func TestBackpressureAndDeadlines(t *testing.T) {
	c := newConn("blocked", func([]byte) error { return nil }, nil)
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := c.Write(make([]byte, (window+1)*chunkSize))
	if n != window*chunkSize || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("n=%d error=%v", n, err)
	}
	c.mu.Lock()
	pending := len(c.tx)
	c.mu.Unlock()
	if pending != window {
		t.Fatalf("unbounded queue: %d", pending)
	}
	readErr := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); readErr <- err }()
	c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	select {
	case err := <-readErr:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("deadline failed to interrupt read")
	}
}
func TestInvalidAndDuplicateFrames(t *testing.T) {
	c := newConn("frames", func([]byte) error { return nil }, nil)
	defer c.Close()
	for _, p := range [][]byte{nil, {1}, frame(9, 0, nil), frame(kindData, 0, nil), frame(kindData, frameLimit, []byte("outside"))} {
		c.receive(p)
	}
	c.receive(frame(kindData, 0, []byte("abc")))
	c.receive(frame(kindData, 0, []byte("abc")))
	c.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 3)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "abc" {
		t.Fatalf("%q %v", b, err)
	}
	c.receive(frame(kindData, 0, []byte("abc")))
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.rx) != 0 || c.rxNext != 1 {
		t.Fatal("duplicate was delivered")
	}
}
func FuzzFrame(f *testing.F) {
	f.Add(frame(kindData, 0, []byte("payload")))
	f.Add([]byte{1, 2})
	f.Fuzz(func(t *testing.T, p []byte) {
		if validFrame(p) {
			if len(p) < headerSize || len(p) > headerSize+chunkSize {
				t.Fatal("invalid bounds")
			}
			_ = binary.BigEndian.Uint64(p[2:10])
		}
	})
}
