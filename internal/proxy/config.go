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
	SOCKS, HTTP              string
	NoEncryption             bool
	AllowPrivate             bool
	AllowedPorts             []int
	MaxStreams, MaxTunnels   int
	IdleSeconds, DialSeconds int
	StreamWindow             int
}

func DefaultConfig(role string) Config {
	c := Config{Role: role, MaxStreams: 64, MaxTunnels: 4, IdleSeconds: 300,
		DialSeconds: 15, StreamWindow: 1024 * 1024, AllowedPorts: []int{80, 443}}
	if role == "edge" {
		c.SOCKS, c.HTTP = "127.0.0.1:1080", "127.0.0.1:8080"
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
	if len(c.AllowedPorts) == 0 {
		return errors.New("allowed ports cannot be empty")
	}
	for _, port := range c.AllowedPorts {
		if port < 1 || port > 65535 {
			return errors.New("invalid allowed port")
		}
	}
	for _, addr := range []string{c.SOCKS, c.HTTP} {
		if addr != "" {
			if err := Loopback(addr); err != nil {
				return err
			}
		}
	}
	if c.Role == "edge" && c.SOCKS == "" && c.HTTP == "" {
		return errors.New("client needs at least one listener")
	}
	if c.Role == "exit" && (c.SOCKS != "" || c.HTTP != "") {
		return errors.New("server cannot have local proxy listeners")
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

func Loopback(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("listener must be a numeric loopback address and port")
	}
	ip := net.ParseIP(host)
	p, err := strconv.Atoi(port)
	if ip == nil || !ip.IsLoopback() || err != nil || p < 1 || p > 65535 {
		return errors.New("unauthenticated local listeners require a loopback IP and port 1..65535")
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
		TLS:    &tls.Config{MinVersion: tls.VersionTLS12},
		Server: c.Role == "exit", MaxTunnels: c.MaxTunnels}, nil
}
