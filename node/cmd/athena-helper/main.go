package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"

	"github.com/MinatoNami/project-athena/node/internal/helper"
)

const version = "0.1.0"

const usage = `athena-helper — Athena's privileged node helper

  athena-helper serve [--config /etc/athena-helper/helper.json]
  athena-helper check [--config /etc/athena-helper/helper.json]
  athena-helper validate --config FILE --grant-public-key FILE [--node-state FILE]
  athena-helper version

The helper performs one fixed verb per granted action, verifies every grant
itself and listens only on a local unix socket for the node agent. validate
checks files before they are installed and writes nothing.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	switch os.Args[1] {
	case "serve", "check":
		fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
		path := fs.String("config", "/etc/athena-helper/helper.json", "helper config file")
		_ = fs.Parse(os.Args[2:])
		h, cfg, err := build(*path)
		if err != nil {
			slog.Error("helper refused to start", "error", err)
			os.Exit(1)
		}
		if os.Args[1] == "check" {
			fmt.Printf("ok: node %s, actions %v\n", h.NodeID, cfg.Actions)
			return
		}
		if err := serve(h, cfg); err != nil {
			slog.Error("helper failed", "error", err)
			os.Exit(1)
		}
	case "validate":
		fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
		config := fs.String("config", "", "helper config file to validate")
		grantKey := fs.String("grant-public-key", "", "grant public key file to validate")
		state := fs.String("node-state", helper.DefaultConfig().NodeState, "node identity, if enrolled")
		_ = fs.Parse(os.Args[2:])
		if err := helper.ValidateInstall(*config, *grantKey, *state); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func build(path string) (*helper.Helper, helper.Config, error) {
	cfg, err := helper.LoadConfig(path)
	if err != nil {
		return nil, cfg, err
	}
	identity, taskKey, err := helper.LoadNodeIdentity(cfg.NodeState)
	if err != nil {
		return nil, cfg, err
	}
	grantKey, err := helper.LoadGrantKey(cfg.GrantPublicKeyFile)
	if err != nil {
		return nil, cfg, err
	}
	if err := helper.CheckDistinctKeys(grantKey, taskKey); err != nil {
		return nil, cfg, err
	}
	management, err := helper.ManagementHost(identity.CoreURL)
	if err != nil {
		return nil, cfg, err
	}
	protected := append([]string{management}, cfg.ProtectedHosts...)
	store, err := helper.OpenStore(cfg.StateDir)
	if err != nil {
		return nil, cfg, err
	}
	var docker helper.Docker
	if cfg.DockerSocket != "" {
		docker = helper.NewDockerSocket(cfg.DockerSocket)
	}
	verbs := helper.BuildVerbs(cfg, helper.SystemRunner{},
		func() ([]string, error) { return protected, nil }, docker)
	return &helper.Helper{
		NodeID:   identity.NodeID,
		GrantKey: grantKey,
		Verbs:    verbs,
		Store:    store,
	}, cfg, nil
}

func serve(h *helper.Helper, cfg helper.Config) error {
	gid := -1
	if cfg.SocketGroup != "" {
		group, err := user.LookupGroup(cfg.SocketGroup)
		if err != nil {
			return fmt.Errorf("socket group %s: %w", cfg.SocketGroup, err)
		}
		if gid, err = strconv.Atoi(group.Gid); err != nil {
			return err
		}
	}
	listener, err := helper.Listen(cfg.Socket, gid)
	if err != nil {
		return err
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-signals
		listener.Close()
	}()
	slog.Info("helper started", "node_id", h.NodeID, "socket", cfg.Socket,
		"grant_key", helper.KeyFingerprint(h.GrantKey), "actions", cfg.Actions, "version", version)
	return h.Serve(listener)
}
