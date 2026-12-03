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
			func(c *Config) { c.AllowedPorts = nil },
			func(c *Config) { c.AllowedPorts = []int{65536} },
			func(c *Config) { c.MQTTPassword = "orphan-password" },
		} {
			bad := cfg
			mutate(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatal("invalid config accepted")
			}
		}
	}
	for _, addr := range []string{"0.0.0.0:1080", "localhost:1080", "127.0.0.1:0", "127.0.0.1:65536", "[::]:1080"} {
		if err := Loopback(addr); err == nil {
			t.Fatal("unsafe listener accepted", addr)
		}
	}
	if err := Loopback("[::1]:1080"); err != nil {
		t.Fatal(err)
	}
}
