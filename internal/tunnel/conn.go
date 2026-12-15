package tunnel

import (
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	chunkSize       = 16 * 1024
	window          = 128
	ackThreshold    = 256 * 1024
	frameLimit      = 8192
	headerSize      = 10
	kindData        = 1
	kindAck         = 2
	kindClose       = 3
	retryAfter      = time.Second
	progressTimeout = 30 * time.Second
)

type packet struct {
	data []byte
	sent time.Time
}
type Stats struct {
	Sent, Received, Retransmits, Duplicates                            atomic.Uint64
	DataFrames, SmallFrames, PublishedBytes, PeakTxBytes, BlockedNanos atomic.Uint64
}

// Conn restores a bounded, ordered byte stream above MQTT QoS 0. ACKs grant
// credit only after Read consumes a complete frame, not after broker delivery.
type Conn struct {
	id                            string
	send                          func([]byte) error
	remove                        func()
	mu                            sync.Mutex
	readMu, writeMu               sync.Mutex
	tx                            map[uint64]*packet
	rx                            map[uint64][]byte
	txNext, txAck, rxNext         uint64
	rxOffset                      int
	txBytes, rxBytes              int
	ackDirty                      bool
	ackBytes                      int
	lastProgress                  time.Time
	rd, wd                        time.Time
	err                           error
	readWake, writeWake, sendWake chan struct{}
	done                          chan struct{}
	once                          sync.Once
	Stats                         Stats
}

func newConn(id string, send func([]byte) error, remove func()) *Conn {
	c := &Conn{id: id, send: send, remove: remove, tx: make(map[uint64]*packet), rx: make(map[uint64][]byte), lastProgress: time.Now(), readWake: make(chan struct{}, 1), writeWake: make(chan struct{}, 1), sendWake: make(chan struct{}, 1), done: make(chan struct{})}
	go c.run()
	return c
}
func notify(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
func frame(kind byte, seq uint64, data []byte) []byte {
	b := make([]byte, headerSize+len(data))
	b[0] = 1
	b[1] = kind
	binary.BigEndian.PutUint64(b[2:10], seq)
	copy(b[10:], data)
	return b
}
func validFrame(b []byte) bool {
	if len(b) < headerSize || b[0] != 1 {
		return false
	}
	switch b[1] {
	case kindData:
		return len(b) > headerSize && len(b) <= headerSize+chunkSize
	case kindAck, kindClose:
		return len(b) == headerSize
	}
	return false
}
func (c *Conn) receive(b []byte) {
	if !validFrame(b) {
		return
	}
	if b[1] == kindClose {
		c.fail(io.EOF)
		return
	}
	seq := binary.BigEndian.Uint64(b[2:10])
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	switch b[1] {
	case kindAck:
		if seq > c.txAck && seq <= c.txNext {
			for n := c.txAck; n < seq; n++ {
				if p := c.tx[n]; p != nil {
					c.txBytes -= len(p.data) - headerSize
				}
				delete(c.tx, n)
			}
			c.txAck = seq
			c.lastProgress = time.Now()
			notify(c.writeWake)
		}
	case kindData:
		if seq < c.rxNext {
			c.Stats.Duplicates.Add(1)
			c.ackDirty = true
			notify(c.sendWake)
		} else if seq-c.rxNext < frameLimit {
			if _, ok := c.rx[seq]; !ok {
				if c.rxBytes+len(b)-headerSize <= window*chunkSize {
					// The MQTT payload slice is freshly allocated per message
					// and never mutated after delivery, so retain it directly
					// instead of copying every 16 KiB frame.
					c.rx[seq] = b[headerSize:]
					c.rxBytes += len(b) - headerSize
					notify(c.readWake)
				}
			} else {
				c.Stats.Duplicates.Add(1)
				c.ackDirty = true
				notify(c.sendWake)
			}
		}
	}
	c.mu.Unlock()
}
func (c *Conn) run() {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	coalesce := time.NewTimer(time.Hour)
	defer coalesce.Stop()
	defer func() { _ = c.send(frame(kindClose, 0, nil)) }()
	for {
		select {
		case <-c.done:
			return
		case <-c.sendWake:
			if !coalesce.Stop() {
				select {
				case <-coalesce.C:
				default:
				}
			}
			coalesce.Reset(200 * time.Microsecond)
			select {
			case <-c.done:
				return
			case <-coalesce.C:
			}
		case <-ticker.C:
		}
		c.mu.Lock()
		if c.err != nil {
			c.mu.Unlock()
			return
		}
		if len(c.tx) > 0 && time.Since(c.lastProgress) > progressTimeout {
			c.mu.Unlock()
			c.fail(errors.New("MQTT end-to-end ACK timeout"))
			return
		}
		ack, seq := c.ackDirty, c.rxNext
		c.ackDirty = false
		c.ackBytes = 0
		keys := make([]uint64, 0, len(c.tx))
		for n, p := range c.tx {
			if p.sent.IsZero() || time.Since(p.sent) >= retryAfter {
				keys = append(keys, n)
			}
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		packets := make([][]byte, 0, len(keys))
		for _, n := range keys {
			p := c.tx[n]
			payload := len(p.data) - headerSize
			if !p.sent.IsZero() {
				c.Stats.Retransmits.Add(1)
			} else {
				c.Stats.DataFrames.Add(1)
				if payload < 1024 {
					c.Stats.SmallFrames.Add(1)
				}
			}
			c.Stats.PublishedBytes.Add(uint64(payload))
			p.sent = time.Now()
			packets = append(packets, p.data)
		}
		c.mu.Unlock()
		if ack {
			if err := c.send(frame(kindAck, seq, nil)); err != nil {
				c.fail(err)
				return
			}
		}
		for _, b := range packets {
			select {
			case <-c.done:
				return
			default:
			}
			if err := c.send(b); err != nil {
				c.fail(err)
				return
			}
		}
	}
}
func wait(wake, done <-chan struct{}, deadline time.Time) error {
	var timer *time.Timer
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		timer = time.NewTimer(time.Until(deadline))
		timeout = timer.C
		defer timer.Stop()
	}
	select {
	case <-wake:
		return nil
	case <-done:
		return net.ErrClosed
	case <-timeout:
		return os.ErrDeadlineExceeded
	}
}
func (c *Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return 0, err
		}
		if !c.rd.IsZero() && !time.Now().Before(c.rd) {
			c.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if b, ok := c.rx[c.rxNext]; ok {
			n := copy(p, b[c.rxOffset:])
			c.rxOffset += n
			c.Stats.Received.Add(uint64(n))
			ackNow := false
			if c.rxOffset == len(b) {
				c.rxBytes -= len(b)
				delete(c.rx, c.rxNext)
				c.rxNext++
				c.rxOffset = 0
				c.ackDirty = true
				c.ackBytes += len(b)
				if c.ackBytes >= ackThreshold {
					ackNow = true
				}
			}
			c.mu.Unlock()
			if ackNow {
				notify(c.sendWake)
			}
			return n, nil
		}
		deadline := c.rd
		c.mu.Unlock()
		if err := wait(c.readWake, c.done, deadline); err != nil {
			return 0, err
		}
	}
}
func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n := 0
	for len(p) > 0 {
		c.mu.Lock()
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return n, err
		}
		if !c.wd.IsZero() && !time.Now().Before(c.wd) {
			c.mu.Unlock()
			return n, os.ErrDeadlineExceeded
		}
		if len(c.tx) < frameLimit && c.txBytes < window*chunkSize {
			k := min(len(p), chunkSize, window*chunkSize-c.txBytes)
			if len(c.tx) == 0 {
				c.lastProgress = time.Now()
			}
			var last *packet
			if c.txNext > 0 {
				last = c.tx[c.txNext-1]
			}
			if last != nil && last.sent.IsZero() && len(last.data)-headerSize < chunkSize {
				k = min(k, chunkSize-(len(last.data)-headerSize))
				last.data = append(last.data, p[:k]...)
			} else {
				c.tx[c.txNext] = &packet{data: frame(kindData, c.txNext, p[:k])}
				c.txNext++
			}
			c.txBytes += k
			if uint64(c.txBytes) > c.Stats.PeakTxBytes.Load() {
				c.Stats.PeakTxBytes.Store(uint64(c.txBytes))
			}
			c.Stats.Sent.Add(uint64(k))
			c.mu.Unlock()
			notify(c.sendWake)
			n += k
			p = p[k:]
			continue
		}
		deadline := c.wd
		c.mu.Unlock()
		started := time.Now()
		err := wait(c.writeWake, c.done, deadline)
		c.Stats.BlockedNanos.Add(uint64(time.Since(started)))
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
func (c *Conn) fail(err error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.err = err
		close(c.done)
		c.mu.Unlock()
		if c.remove != nil {
			c.remove()
		}
		slog.Debug("transport closed", "id", c.id, "error", err, "sent", c.Stats.Sent.Load(), "received", c.Stats.Received.Load(), "retransmits", c.Stats.Retransmits.Load(), "duplicates", c.Stats.Duplicates.Load(), "data_frames", c.Stats.DataFrames.Load(), "small_frames", c.Stats.SmallFrames.Load(), "published_bytes", c.Stats.PublishedBytes.Load(), "peak_tx_bytes", c.Stats.PeakTxBytes.Load(), "blocked_ns", c.Stats.BlockedNanos.Load())
	})
}
func (c *Conn) Close() error { c.fail(net.ErrClosed); return nil }
func (c *Conn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.rd = t
	c.wd = t
	c.mu.Unlock()
	notify(c.readWake)
	notify(c.writeWake)
	return nil
}
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rd = t
	c.mu.Unlock()
	notify(c.readWake)
	return nil
}
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wd = t
	c.mu.Unlock()
	notify(c.writeWake)
	return nil
}

type addr string

func (a addr) Network() string       { return "mqtt" }
func (a addr) String() string        { return string(a) }
func (c *Conn) LocalAddr() net.Addr  { return addr("local/" + c.id) }
func (c *Conn) RemoteAddr() net.Addr { return addr("remote/" + c.id) }
