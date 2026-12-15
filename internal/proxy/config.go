package proxy

import (
	"crypto/tls"
	"errors"
	"net"
	"strconv"

	"example.com/mqttproxy/internal/secure"
	"example.com/mqttproxy/internal/tunnel"
)

type Config struct {
	Role, Broker, Password   string
	MQTTUser, MQTTPassword   string
	SOCKS                    string
	NoEncryption             bool
	SkipVerify               bool
	AllowPrivate             bool
	MaxStreams, MaxTunnels   int
	IdleSeconds, DialSeconds int
	StreamWindow             int
}

func DefaultConfig(role string) Config {
	c := Config{Role: role, MaxStreams: 256, MaxTunnels: 4, IdleSeconds: 300,
		DialSeconds: 15, StreamWindow: 1024 * 1024}
	if role == "edge" {
		c.SOCKS = "127.0.0.1:1080"
	}
	return c
}

func (c Config) Validate() error {
	if c.Role != "edge" && c.Role != "exit" {
		return errors.New("role must be edge or exit")
	}
	if _, err := secure.Derive(c.Password); err != nil {
		return err
	}
	if c.MaxStreams < 1 || c.MaxStreams > 1024 || c.MaxTunnels < 1 || c.MaxTunnels > 32 ||
		c.IdleSeconds < 1 || c.IdleSeconds > 86400 || c.DialSeconds < 1 || c.DialSeconds > 300 ||
		c.StreamWindow < 256*1024 || c.StreamWindow > 16*1024*1024 {
		return errors.New("invalid resource limits")
	}
	if c.SOCKS != "" {
		if err := ListenAddress(c.SOCKS); err != nil {
			return err
		}
	}
	if c.Role == "edge" && c.SOCKS == "" {
		return errors.New("client needs a SOCKS5/HTTP listener")
	}
	if c.Role == "exit" && c.SOCKS != "" {
		return errors.New("server cannot have a local proxy listener")
	}
	if c.MQTTPassword != "" && c.MQTTUser == "" {
		return errors.New("MQTT password requires a username")
	}
	bc, err := c.BrokerConfig()
	if err != nil {
		return err
	}
	return bc.Validate()
}

func ListenAddress(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("listener must be an address and port, e.g. 127.0.0.1:1080 or 0.0.0.0:1080")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return errors.New("listener port must be 1..65535")
	}
	if host != "" && net.ParseIP(host) == nil {
		for _, r := range host {
			if !(r == '-' || r == '.' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
				return errors.New("invalid listener host")
			}
		}
	}
	return nil
}

func (c Config) BrokerConfig() (tunnel.BrokerConfig, error) {
	identity, err := secure.Derive(c.Password)
	if err != nil {
		return tunnel.BrokerConfig{}, err
	}
	return tunnel.BrokerConfig{URL: c.Broker, Prefix: identity.Prefix,
		Username: c.MQTTUser, Password: c.MQTTPassword,
		TLS:    &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.SkipVerify},
		Server: c.Role == "exit", MaxTunnels: c.MaxTunnels}, nil
}
