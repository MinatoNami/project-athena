package helper

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

type Config struct {
	Socket              string   `json:"socket"`
	SocketGroup         string   `json:"socket_group"`
	StateDir            string   `json:"state_dir"`
	NodeState           string   `json:"node_state"`
	GrantPublicKeyFile  string   `json:"grant_public_key_file"`
	DockerSocket        string   `json:"docker_socket"`
	Actions             []string `json:"actions"`
	ProtectedHosts      []string `json:"protected_hosts"`
	ProtectedUnits      []string `json:"protected_units"`
	ProtectedContainers []string `json:"protected_containers"`
	TetragonPolicyDir   string   `json:"tetragon_policy_dir"`
}

func DefaultConfig() Config {
	return Config{
		Socket:             "/run/athena-helper/helper.sock",
		SocketGroup:        "athena-node",
		StateDir:           "/var/lib/athena-helper",
		NodeState:          "/var/lib/athena-node/node.json",
		GrantPublicKeyFile: "/etc/athena-helper/grant.pub",
		DockerSocket:       "/var/run/docker.sock",
		TetragonPolicyDir:  DefaultTetragonPolicyDir,
		Actions:            append([]string(nil), AllActions...),
	}
}

func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("helper config %s: %w", path, err)
	}
	for _, action := range cfg.Actions {
		known := false
		for _, candidate := range AllActions {
			known = known || candidate == action
		}
		if !known {
			return cfg, fmt.Errorf("helper config names unknown action %q", action)
		}
	}
	return cfg, nil
}

type NodeIdentity struct {
	NodeID        string `json:"node_id"`
	CoreURL       string `json:"core_url"`
	CorePublicKey string `json:"core_public_key"`
}

func LoadNodeIdentity(path string) (NodeIdentity, ed25519.PublicKey, error) {
	var id NodeIdentity
	raw, err := os.ReadFile(path)
	if err != nil {
		return id, nil, fmt.Errorf("the node is not enrolled (%s): %w", path, err)
	}
	if err := json.Unmarshal(raw, &id); err != nil {
		return id, nil, fmt.Errorf("node state %s is corrupt: %w", path, err)
	}
	if !uuidPattern.MatchString(id.NodeID) {
		return id, nil, fmt.Errorf("node state %s has no node id", path)
	}
	taskKey, err := base64.StdEncoding.DecodeString(id.CorePublicKey)
	if err != nil || len(taskKey) != ed25519.PublicKeySize {
		return id, nil, fmt.Errorf("node state %s has no node-task public key", path)
	}
	return id, ed25519.PublicKey(taskKey), nil
}

func LoadGrantKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("no pinned grant public key at %s: %w", path, err)
	}
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%s is not a raw or base64 Ed25519 public key", path)
	}
	return ed25519.PublicKey(decoded), nil
}

func ManagementHost(coreURL string) (string, error) {
	parsed, err := url.Parse(coreURL)
	if err != nil || parsed.Hostname() == "" {
		return "", fmt.Errorf("the node's core URL %q has no host", coreURL)
	}
	return parsed.Hostname(), nil
}

func BuildVerbs(cfg Config, run Runner, protected func() ([]string, error), docker Docker) map[string]Verb {
	firewall := &Firewall{Run: run, Protected: protected, Resolve: net.LookupIP}
	all := map[string]Verb{
		ActionFirewallBlock:  firewall,
		ActionIndicatorBlock: &IndicatorBlock{Firewall: firewall},
		ActionServiceStop:    &Services{Run: run, Extra: cfg.ProtectedUnits},
		ActionContainerIsolate: &Containers{
			Docker: docker, Extra: cfg.ProtectedContainers,
		},
		ActionPackagePin:         &Packages{Run: run},
		ActionSensorPolicyApply:  &TetragonPolicies{Run: run, Dir: cfg.TetragonPolicyDir},
		ActionSensorPolicyRemove: &TetragonPolicies{Run: run, Dir: cfg.TetragonPolicyDir, Remove: true},
	}
	enabled := map[string]Verb{}
	for _, action := range cfg.Actions {
		if verb, ok := all[action]; ok {
			enabled[action] = verb
		}
	}
	return enabled
}
