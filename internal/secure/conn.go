package secure

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/flynn/noise"
)

const (
	maxRecord  = 32 * 1024
	tagSize    = 16
	rekeyEvery = 1 << 16
)

// Conn is an ordered, authenticated record stream. Plaintext mode uses GMAC:
// payload remains visible, but the header, contents and sequence are authenticated.
type Conn struct {
	net.Conn
	tx, rx              *noise.CipherState
	plain               bool
	readMu, writeMu     sync.Mutex
	readWire, writeWire []byte
	pending             []byte
}

func Handshake(ctx context.Context, raw net.Conn, identity Identity, client, plain bool) (_ *Conn, err error) {
	defer func() {
		if err != nil {
			raw.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		if err := raw.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		raw.SetDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stop() {
			<-interrupted
		}
		if ctx.Err() != nil {
			err = ctx.Err()
			raw.Close()
		} else if err == nil {
			err = raw.SetDeadline(time.Time{})
		}
	}()
	mode := "aes256gcm"
	if plain {
		mode = "plaintext-gmac"
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256),
		Pattern:     noise.HandshakeNN, Initiator: client,
		PresharedKey: identity.PSK[:], PresharedKeyPlacement: 0,
		Prologue: []byte("mqttproxy/v2/" + mode + "/" + identity.Prefix),
	})
	if err != nil {
		return nil, err
	}
	var tx, rx *noise.CipherState
	if client {
		message, _, _, e := hs.WriteMessage(nil, []byte("edge"))
		if e != nil {
			return nil, e
		}
		if e = writeHandshake(raw, message); e != nil {
			return nil, e
		}
		message, e = readHandshake(raw)
		if e != nil {
			return nil, e
		}
		payload, first, second, e := hs.ReadMessage(nil, message)
		if e != nil || !bytes.Equal(payload, []byte("exit")) {
			return nil, errors.New("peer authentication failed (UUID or encryption mode mismatch)")
		}
		tx, rx = first, second
	} else {
		message, e := readHandshake(raw)
		if e != nil {
			return nil, e
		}
		payload, _, _, e := hs.ReadMessage(nil, message)
		if e != nil || !bytes.Equal(payload, []byte("edge")) {
			return nil, errors.New("peer authentication failed (UUID or encryption mode mismatch)")
		}
		message, first, second, e := hs.WriteMessage(nil, []byte("exit"))
		if e != nil {
			return nil, e
		}
		if e = writeHandshake(raw, message); e != nil {
			return nil, e
		}
		tx, rx = second, first
	}
	c := &Conn{Conn: raw, tx: tx, rx: rx, plain: plain,
		readWire: make([]byte, 2+maxRecord+tagSize), writeWire: make([]byte, 2+maxRecord+tagSize)}
	// Confirm the fresh responder key before accepting application streams. A
	// replayed initial handshake alone must not count as an authenticated client.
	if client {
		_, err = c.Write([]byte{1})
	} else {
		var confirm [1]byte
		_, err = io.ReadFull(c, confirm[:])
		if err == nil && confirm[0] != 1 {
			err = errors.New("invalid handshake confirmation")
		}
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

func writeHandshake(w io.Writer, message []byte) error {
	packet := binary.BigEndian.AppendUint16(nil, uint16(len(message)))
	return writeFull(w, append(packet, message...))
}

func readHandshake(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	if size < 48 || size > 128 {
		return nil, errors.New("invalid handshake length")
	}
	message := make([]byte, size)
	_, err := io.ReadFull(r, message)
	return message, err
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func rekey(state *noise.CipherState) {
	if state.Nonce() > 0 && state.Nonce()%rekeyEvery == 0 {
		state.Rekey()
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) == 0 {
		if err := c.readRecord(); err != nil {
			c.Conn.Close()
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *Conn) readRecord() error {
	b := c.readWire
	if _, err := io.ReadFull(c.Conn, b[:2]); err != nil {
		return err
	}
	size := int(binary.BigEndian.Uint16(b[:2]))
	if size <= tagSize || size > maxRecord+tagSize {
		return errors.New("invalid record length")
	}
	if _, err := io.ReadFull(c.Conn, b[2:2+size]); err != nil {
		return err
	}
	var err error
	if c.plain {
		_, err = c.rx.Decrypt(nil, b[:2+size-tagSize], b[2+size-tagSize:2+size])
		if err == nil {
			c.pending = b[2 : 2+size-tagSize]
		}
	} else {
		c.pending, err = c.rx.Decrypt(b[2:2], b[:2], b[2:2+size])
	}
	if err != nil {
		return errors.New("record authentication failed")
	}
	rekey(c.rx)
	return nil
}

func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	written := 0
	for len(p) > 0 {
		n := min(len(p), maxRecord)
		b := c.writeWire
		binary.BigEndian.PutUint16(b[:2], uint16(n+tagSize))
		var packet []byte
		var err error
		if c.plain {
			copy(b[2:], p[:n])
			packet, err = c.tx.Encrypt(b[:2+n], b[:2+n], nil)
		} else {
			packet, err = c.tx.Encrypt(b[:2], b[:2], p[:n])
		}
		if err == nil {
			err = writeFull(c.Conn, packet)
		}
		if err != nil {
			c.Conn.Close()
			return written, err
		}
		rekey(c.tx)
		written += n
		p = p[n:]
	}
	return written, nil
}
