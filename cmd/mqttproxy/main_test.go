package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"strings"
	"testing"

	"example.com/mqttproxy/internal/secure"
)

func TestCommands(t *testing.T) {
	var out, errs bytes.Buffer
	if err := run(context.Background(), []string{"uuid"}, &out, &errs); err != nil {
		t.Fatal(err)
	}
	password := strings.TrimSpace(out.String())
	id, err := secure.Derive(password)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(context.Background(), []string{"topic", "--password", password}, &out, &errs); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != id.Prefix {
		t.Fatal("wrong topic")
	}
	t.Setenv("MQP_TEST_SECRET", password)
	out.Reset()
	if err := run(context.Background(), []string{"topic", "--password-env", "MQP_TEST_SECRET"}, &out, &errs); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != id.Prefix {
		t.Fatal("environment changed topic")
	}
	for _, command := range []string{"client", "server", "topic", "broker", "uuid"} {
		if err := run(context.Background(), []string{command, "--help"}, &out, &errs); !errors.Is(err, flag.ErrHelp) {
			t.Fatal(command, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := run(ctx, []string{"server", "--broker", "tcp://127.0.0.1:1883", "--password-env", "MQP_TEST_SECRET", "--no-encryption"}, &out, &errs); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidArguments(t *testing.T) {
	password, _ := secure.NewUUID()
	for _, args := range [][]string{
		{"server", "--broker", "tcp://127.0.0.1:1883"},
		{"server", "--password", "weak"},
		{"client", "--password", password, "--broker", "tcp://127.0.0.1:1883", "--socks-listen", "0.0.0.0:1080"},
		{"client", "--password", password, "--broker", "tcp://127.0.0.1:1883", "--http-listen=", "--socks-listen="},
		{"server", "--password", password, "--broker", "tcp://127.0.0.1:1883", "--allowed-ports", "80,no"},
		{"server", "--password", password, "--broker", "tcp://127.0.0.1:1883", "--mqtt-password", "unused"},
		{"topic", "--password", password, "--password-env", "ALSO_SET"},
		{"topic", "--password-env", "MQP_TEST_UNSET"},
		{"topic", "extra"},
		{"uuid", "--unknown"},
		{"unknown"},
		{"broker", "--listen", "0.0.0.0:1883"},
		{"broker", "--mqtt-username", "user"},
	} {
		var out, errs bytes.Buffer
		err := run(context.Background(), args, &out, &errs)
		if err == nil {
			t.Fatalf("invalid options accepted: %s", args[0])
		}
		if strings.Contains(err.Error()+out.String()+errs.String(), password) {
			t.Fatal("password leaked in diagnostic")
		}
	}
}
