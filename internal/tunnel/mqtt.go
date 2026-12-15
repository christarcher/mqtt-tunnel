package tunnel

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

type BrokerConfig struct {
	URL, Prefix, Username, Password string
	TLS                             *tls.Config
	Server                          bool
	MaxTunnels                      int
}
type Bus struct {
	client mqtt.Client
	cfg    BrokerConfig
	mu     sync.Mutex
	conns  map[string]*Conn
	accept chan *Conn
	done   chan struct{}
	once   sync.Once
}

func (cfg BrokerConfig) Validate() error {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || (u.Scheme != "tcp" && u.Scheme != "ssl") || u.User != nil ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return errors.New("broker must be tcp://host:port or ssl://host:port, without credentials, path or query")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return errors.New("broker requires an explicit host and port")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return errors.New("invalid broker port")
	}
	if cfg.Prefix == "" || strings.ContainsAny(cfg.Prefix, "#+\x00") || strings.HasPrefix(cfg.Prefix, "$") || len(cfg.Prefix) > 128 || !utf8.ValidString(cfg.Prefix) {
		return errors.New("invalid MQTT topic prefix")
	}
	if cfg.MaxTunnels < 1 || cfg.MaxTunnels > 32 {
		return errors.New("max tunnels must be 1..32")
	}
	if len(cfg.Username) > 65535 || len(cfg.Password) > 65535 || !utf8.ValidString(cfg.Username) || strings.ContainsRune(cfg.Username, 0) {
		return errors.New("invalid MQTT credentials")
	}
	return nil
}

func Connect(ctx context.Context, cfg BrokerConfig) (*Bus, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	b := &Bus{cfg: cfg, conns: make(map[string]*Conn), accept: make(chan *Conn, cfg.MaxTunnels), done: make(chan struct{})}
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	opts := mqtt.NewClientOptions().AddBroker(cfg.URL).SetClientID("mqp-" + id).SetProtocolVersion(4).SetCleanSession(true).SetAutoReconnect(false).SetConnectRetry(false).SetOrderMatters(true).SetKeepAlive(20 * time.Second).SetPingTimeout(10 * time.Second).SetConnectTimeout(10 * time.Second).SetWriteTimeout(10 * time.Second)
	opts.SetUsername(cfg.Username).SetPassword(cfg.Password).SetTLSConfig(cfg.TLS)
	opts.SetConnectionLostHandler(func(_ mqtt.Client, _ error) { b.stop() })
	opts.SetDefaultPublishHandler(func(_ mqtt.Client, m mqtt.Message) { b.receive(m) })
	b.client = mqtt.NewClient(opts)
	if err = await(ctx, b.client.Connect()); err != nil {
		b.Close()
		return nil, err
	}
	direction := "down"
	if cfg.Server {
		direction = "up"
	}
	token := b.client.Subscribe(cfg.Prefix+"/"+direction+"/+", 0, nil)
	if err = await(ctx, token); err != nil {
		b.Close()
		return nil, err
	}
	for _, qos := range token.(*mqtt.SubscribeToken).Result() {
		if qos == 0x80 {
			b.Close()
			return nil, errors.New("MQTT subscription rejected")
		}
	}
	return b, nil
}
func await(ctx context.Context, t mqtt.Token) error {
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errors.New("MQTT operation timeout")
	case <-t.Done():
		return t.Error()
	}
}
func randomID() (string, error) {
	var b [16]byte
	_, err := rand.Read(b[:])
	return hex.EncodeToString(b[:]), err
}
func (b *Bus) newLocked(id string) *Conn {
	direction := "up"
	if b.cfg.Server {
		direction = "down"
	}
	topic := b.cfg.Prefix + "/" + direction + "/" + id
	c := newConn(id, func(p []byte) error {
		select {
		case <-b.done:
			return net.ErrClosed
		default:
		}
		token := b.client.Publish(topic, 0, false, p)
		// Do not wait for QoS 0 completion on the hot path: paho's outbound
		// writer is already serialized and connection loss closes the bus.
		select {
		case <-token.Done():
			return token.Error()
		default:
			return nil
		}
	}, func() { b.mu.Lock(); delete(b.conns, id); b.mu.Unlock() })
	b.conns[id] = c
	return c
}
func (b *Bus) Dial() (*Conn, error) {
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	select {
	case <-b.done:
		return nil, net.ErrClosed
	default:
	}
	if len(b.conns) >= b.cfg.MaxTunnels {
		return nil, errors.New("tunnel limit reached")
	}
	return b.newLocked(id), nil
}
func validID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
func (b *Bus) receive(m mqtt.Message) {
	if m.Retained() || !validFrame(m.Payload()) {
		return
	}
	direction := "down"
	if b.cfg.Server {
		direction = "up"
	}
	id, ok := strings.CutPrefix(m.Topic(), b.cfg.Prefix+"/"+direction+"/")
	if !ok || !validID(id) {
		return
	}
	b.mu.Lock()
	select {
	case <-b.done:
		b.mu.Unlock()
		return
	default:
	}
	c := b.conns[id]
	fresh := false
	if c == nil && b.cfg.Server && m.Payload()[1] == kindData && binary.BigEndian.Uint64(m.Payload()[2:10]) == 0 && len(b.conns) < b.cfg.MaxTunnels {
		c = b.newLocked(id)
		fresh = true
	}
	b.mu.Unlock()
	if c == nil {
		return
	}
	c.receive(m.Payload())
	if fresh {
		select {
		case b.accept <- c:
		default:
			c.fail(fmt.Errorf("accept backlog full"))
		}
	}
}
func (b *Bus) Accept(ctx context.Context) (*Conn, error) {
	select {
	case c := <-b.accept:
		return c, nil
	case <-b.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (b *Bus) Done() <-chan struct{} { return b.done }
func (b *Bus) stop() {
	b.once.Do(func() {
		close(b.done)
		b.mu.Lock()
		all := make([]*Conn, 0, len(b.conns))
		for _, c := range b.conns {
			all = append(all, c)
		}
		b.mu.Unlock()
		for _, c := range all {
			c.fail(net.ErrClosed)
		}
	})
}
func (b *Bus) Close() {
	b.stop()
	if b.client != nil {
		b.client.Disconnect(0)
	}
}
