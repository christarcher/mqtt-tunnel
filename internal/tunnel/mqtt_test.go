package tunnel

import "testing"

func TestBrokerValidation(t *testing.T) {
	cfg := BrokerConfig{URL: "tcp://127.0.0.1:1883", Prefix: "mqttproxy/v2/test", MaxTunnels: 4}
	for _, address := range []string{"tcp://127.0.0.1:1883", "ssl://broker.example.invalid:8883", "tcp://[::1]:1883"} {
		cfg.URL = address
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	for _, address := range []string{"", "http://localhost:1883", "tcp://u:p@localhost:1883", "tcp://localhost", "tcp://localhost:0", "tcp://localhost:65536", "tcp://localhost:1883/path", "tcp://localhost:1883?q=1", "tcp://localhost:1883#x"} {
		cfg.URL = address
		if err := cfg.Validate(); err == nil {
			t.Fatal("invalid broker accepted")
		}
	}
	cfg.URL = "tcp://127.0.0.1:1883"
	for _, prefix := range []string{"", "mqtt/+", "mqtt/#", "$SYS/test", "test\x00"} {
		cfg.Prefix = prefix
		if err := cfg.Validate(); err == nil {
			t.Fatal("unsafe topic accepted")
		}
	}
}
