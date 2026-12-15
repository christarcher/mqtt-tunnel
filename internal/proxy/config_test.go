package proxy

import (
	"testing"

	"example.com/mqttproxy/internal/secure"
)

func TestConfig(t *testing.T) {
	password, _ := secure.NewUUID()
	for _, role := range []string{"edge", "exit"} {
		cfg := DefaultConfig(role)
		cfg.Password, cfg.Broker = password, "tcp://127.0.0.1:1883"
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		for _, mutate := range []func(*Config){
			func(c *Config) { c.Password = "" },
			func(c *Config) { c.Password = "weak"; c.NoEncryption = true },
			func(c *Config) { c.Broker = "tcp://127.0.0.1" },
			func(c *Config) { c.MaxStreams = 0 },
			func(c *Config) { c.MaxTunnels = 33 },
			func(c *Config) { c.StreamWindow = 1 },
			func(c *Config) { c.DialSeconds = 0 },
			func(c *Config) { c.IdleSeconds = 86401 },
			func(c *Config) { c.MQTTPassword = "orphan-password" },
		} {
			bad := cfg
			mutate(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatal("invalid config accepted")
			}
		}
	}
	emptySocks := DefaultConfig("edge")
	emptySocks.Password, emptySocks.Broker, emptySocks.SOCKS = password, "tcp://127.0.0.1:1883", ""
	if err := emptySocks.Validate(); err == nil {
		t.Fatal("client without SOCKS listener accepted")
	}
	exitSocks := DefaultConfig("exit")
	exitSocks.Password, exitSocks.Broker, exitSocks.SOCKS = password, "tcp://127.0.0.1:1883", "127.0.0.1:1080"
	if err := exitSocks.Validate(); err == nil {
		t.Fatal("server with SOCKS listener accepted")
	}
	tlsCfg := DefaultConfig("edge")
	tlsCfg.Password, tlsCfg.Broker = password, "ssl://127.0.0.1:8883"
	bc, err := tlsCfg.BrokerConfig()
	if err != nil || bc.TLS.InsecureSkipVerify {
		t.Fatalf("TLS verification should be enabled by default: %v", err)
	}
	tlsCfg.SkipVerify = true
	bc, err = tlsCfg.BrokerConfig()
	if err != nil || !bc.TLS.InsecureSkipVerify {
		t.Fatalf("skip-verify not applied: %v", err)
	}
	for _, addr := range []string{" 127.0.0.1:1080", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1", "bad:port"} {
		if err := ListenAddress(addr); err == nil {
			t.Fatal("invalid listener accepted", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:1080", "[::1]:1080", "0.0.0.0:1080", "[::]:1080", ":1080", "localhost:1080"} {
		if err := ListenAddress(addr); err != nil {
			t.Fatalf("listener rejected %s: %v", addr, err)
		}
	}
}
