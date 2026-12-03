package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"example.com/mqttproxy/internal/proxy"
	"example.com/mqttproxy/internal/secure"
	mqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
)

var logLevel slog.LevelVar

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: &logLevel})))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "Usage: mqttproxy <client|server|uuid|topic|broker> [flags]")
	fmt.Fprintln(w, "  client  --broker tcp://host:port --password UUIDv4 [--socks-listen 127.0.0.1:1080]")
	fmt.Fprintln(w, "  server  --broker tcp://host:port --password UUIDv4 [--allowed-ports 80,443]")
	fmt.Fprintln(w, "  uuid    Generate a cryptographically random UUIDv4")
	fmt.Fprintln(w, "  topic   --password UUIDv4: print the derived MQTT topic prefix")
	fmt.Fprintln(w, "  broker  --listen 127.0.0.1:18883: run a local development broker")
	fmt.Fprintln(w, "Use a command with --help for all options. No certificate or config file is required.")
}

func secret(value, envName string) (string, error) {
	if envName == "" {
		return value, nil
	}
	if value != "" {
		return "", errors.New("use either a password argument or its environment-variable option, not both")
	}
	v, ok := os.LookupEnv(envName)
	if !ok || v == "" {
		return "", errors.New("selected password environment variable is unset or empty")
	}
	return v, nil
}

func run(ctx context.Context, args []string, out, errOut io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		usage(out)
		return nil
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(errOut)
	parse := func() error {
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if f.NArg() != 0 {
			return errors.New("unexpected positional arguments; pass configuration using named flags")
		}
		return nil
	}
	switch args[0] {
	case "uuid":
		if err := parse(); err != nil {
			return err
		}
		id, err := secure.NewUUID()
		if err == nil {
			_, err = fmt.Fprintln(out, id)
		}
		return err
	case "topic":
		password := f.String("password", "", "shared UUIDv4 tunnel password")
		env := f.String("password-env", "", "read tunnel password from this environment variable")
		if err := parse(); err != nil {
			return err
		}
		value, err := secret(*password, *env)
		if err != nil {
			return err
		}
		id, err := secure.Derive(value)
		if err == nil {
			_, err = fmt.Fprintln(out, id.Prefix)
		}
		return err
	case "client", "server":
		role := "edge"
		if args[0] == "server" {
			role = "exit"
		}
		cfg := proxy.DefaultConfig(role)
		f.StringVar(&cfg.Broker, "broker", "", "MQTT URL: tcp://host:port or ssl://host:port")
		f.StringVar(&cfg.Password, "password", "", "required shared UUIDv4 tunnel password")
		passwordEnv := f.String("password-env", "", "read UUIDv4 from this environment variable instead")
		f.StringVar(&cfg.MQTTUser, "mqtt-username", "", "independent MQTT broker username")
		f.StringVar(&cfg.MQTTPassword, "mqtt-password", "", "independent MQTT broker password (not restricted to UUID)")
		mqttEnv := f.String("mqtt-password-env", "", "read MQTT password from this environment variable instead")
		f.BoolVar(&cfg.NoEncryption, "no-encryption", false, "DEBUG: expose payload as plaintext; keep UUID authentication and integrity; set on BOTH peers")
		f.IntVar(&cfg.MaxStreams, "max-streams", cfg.MaxStreams, "maximum active proxy streams, 1..1024")
		f.IntVar(&cfg.StreamWindow, "stream-window", cfg.StreamWindow, "yamux receive window in bytes, 262144..16777216")
		f.IntVar(&cfg.DialSeconds, "dial-timeout", cfg.DialSeconds, "handshake/target connect timeout in seconds, 1..300")
		f.IntVar(&cfg.IdleSeconds, "idle-timeout", cfg.IdleSeconds, "business TCP idle timeout in seconds, 1..86400")
		debug := f.Bool("debug", false, "enable debug logs (passwords are not logged)")
		ports := "80,443"
		if role == "edge" {
			f.StringVar(&cfg.SOCKS, "socks-listen", cfg.SOCKS, "loopback SOCKS5 address:port; empty disables")
			f.StringVar(&cfg.HTTP, "http-listen", cfg.HTTP, "loopback HTTP proxy address:port; empty disables")
		} else {
			f.StringVar(&ports, "allowed-ports", ports, "comma-separated target TCP ports")
			f.BoolVar(&cfg.AllowPrivate, "allow-private", false, "allow private/loopback targets; trusted networks or local tests only")
			f.IntVar(&cfg.MaxTunnels, "max-tunnels", cfg.MaxTunnels, "maximum inbound tunnels on this MQTT client, 1..32; not a client pool")
		}
		if err := parse(); err != nil {
			return err
		}
		var err error
		cfg.Password, err = secret(cfg.Password, *passwordEnv)
		if err != nil {
			return err
		}
		cfg.MQTTPassword, err = secret(cfg.MQTTPassword, *mqttEnv)
		if err != nil {
			return err
		}
		cfg.AllowedPorts = nil
		for _, part := range strings.Split(ports, ",") {
			port, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil || port < 1 || port > 65535 {
				return errors.New("allowed-ports must be a comma-separated list of ports 1..65535")
			}
			cfg.AllowedPorts = append(cfg.AllowedPorts, port)
		}
		if *debug {
			logLevel.Set(slog.LevelDebug)
		}
		a, err := proxy.New(cfg)
		if err != nil {
			return err
		}
		return a.Run(ctx)
	case "broker":
		addr := f.String("listen", "127.0.0.1:18883", "loopback-only development broker")
		username := f.String("mqtt-username", "", "require this MQTT username")
		password := f.String("mqtt-password", "", "require this MQTT password")
		env := f.String("mqtt-password-env", "", "read MQTT password from this environment variable")
		if err := parse(); err != nil {
			return err
		}
		value, err := secret(*password, *env)
		if err != nil {
			return err
		}
		if (*username == "") != (value == "") {
			return errors.New("local broker requires both username and password, or neither")
		}
		if err := proxy.Loopback(*addr); err != nil {
			return err
		}
		server := mqtt.New(&mqtt.Options{Logger: slog.Default()})
		if *username == "" {
			err = server.AddHook(new(auth.AllowHook), nil)
		} else {
			err = server.AddHook(new(auth.Hook), &auth.Options{Ledger: &auth.Ledger{Users: auth.Users{
				*username: {Password: auth.RString(value), ACL: auth.Filters{"#": auth.ReadWrite}},
			}}})
		}
		if err != nil {
			return err
		}
		if err = server.AddListener(listeners.NewTCP(listeners.Config{ID: "local", Address: *addr})); err != nil {
			return err
		}
		if err = server.Serve(); err != nil {
			return err
		}
		defer server.Close()
		slog.Info("ready", "role", "broker", "listen", *addr)
		<-ctx.Done()
		return nil
	default:
		return errors.New("unknown command; use mqttproxy --help")
	}
}
