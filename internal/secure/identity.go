package secure

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Identity separates the public routing namespace from the secret handshake key.
type Identity struct {
	PSK    [32]byte
	Prefix string
}

func NewUUID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]), nil
}

func Derive(password string) (Identity, error) {
	invalid := errors.New("password must be a canonical UUIDv4; generate one with mqttproxy uuid")
	if len(password) != 36 || password[8] != '-' || password[13] != '-' || password[18] != '-' || password[23] != '-' {
		return Identity{}, invalid
	}
	id, err := hex.DecodeString(strings.ReplaceAll(password, "-", ""))
	if err != nil || len(id) != 16 || id[6]>>4 != 4 || id[8]&0xc0 != 0x80 {
		return Identity{}, invalid
	}
	psk, err := hkdf.Key(sha256.New, id, nil, "mqttproxy/v2/noise-psk", 32)
	if err != nil {
		return Identity{}, err
	}
	namespace, err := hkdf.Key(sha256.New, id, nil, "mqttproxy/v2/topic-prefix", 32)
	if err != nil {
		return Identity{}, err
	}
	return Identity{PSK: [32]byte(psk), Prefix: "mqttproxy/v2/" + base64.RawURLEncoding.EncodeToString(namespace)}, nil
}
