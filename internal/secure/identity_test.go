package secure

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestUUIDAndDerivation(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		uuid, err := NewUUID()
		if err != nil {
			t.Fatal(err)
		}
		id, err := Derive(uuid)
		if err != nil {
			t.Fatal(err)
		}
		upper, err := Derive(strings.ToUpper(uuid))
		if err != nil || upper != id {
			t.Fatal("UUID normalization changed identity")
		}
		if seen[id.Prefix] || strings.Contains(id.Prefix, uuid) || strings.Contains(id.Prefix, hex.EncodeToString(id.PSK[:])) {
			t.Fatal("duplicate prefix or secret used as public topic")
		}
		if strings.ContainsAny(id.Prefix[len("mqttproxy/v2/"):], "+/#=") {
			t.Fatal("prefix contains MQTT topic metacharacters")
		}
		seen[id.Prefix] = true
	}
	for _, invalid := range []string{"", "password", "00000000-0000-0000-0000-000000000000", "550e8400-e29b-11d4-a716-446655440000",
		"550e8400-e29b-41d4-7716-446655440000", "550e8400e29b41d4a716446655440000", "550e8400-e29b-41d4-a716-44665544000z",
		" 550e8400-e29b-41d4-a716-446655440000"} {
		if _, err := Derive(invalid); err == nil {
			t.Fatal("invalid password accepted")
		}
	}
}

func FuzzUUID(f *testing.F) {
	f.Add("550e8400-e29b-41d4-a716-446655440000")
	f.Add("invalid")
	f.Fuzz(func(t *testing.T, password string) {
		id, err := Derive(password)
		if err == nil && (len(password) != 36 || len(id.Prefix) != len("mqttproxy/v2/")+43) {
			t.Fatal("invalid identity bounds")
		}
	})
}
