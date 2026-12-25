package helper

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateInstallChecksEveryInputAndWritesNothing(t *testing.T) {
	grantPub, _, _ := ed25519.GenerateKey(rand.Reader)
	taskPub, _, _ := ed25519.GenerateKey(rand.Reader)
	state := func(key ed25519.PublicKey) string {
		raw, _ := json.Marshal(map[string]string{
			"node_id": testNode, "core_url": "https://core.example.test",
			"core_public_key": base64.StdEncoding.EncodeToString(key),
		})
		return string(raw)
	}
	cases := map[string]struct {
		config, key, state, reason string
	}{
		"enrolled":         {`{}`, string(grantPub), state(taskPub), ""},
		"not enrolled yet": {`{"actions":["host.service_stop"]}`, string(grantPub), "", ""},
		"unknown action":   {`{"actions":["host.shell"]}`, string(grantPub), "", "unknown action"},
		"unknown field":    {`{"exec":"x"}`, string(grantPub), "", "unknown field"},
		"bad key":          {`{}`, "not a key", "", "Ed25519 public key"},
		"node-task key":    {`{}`, string(taskPub), state(taskPub), "same key"},
		"corrupt state":    {`{}`, string(grantPub), "{", "corrupt"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(file, content string) string {
				path := filepath.Join(dir, file)
				if content != "" {
					if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return path
			}
			config, key, node := write("helper.json", tc.config), write("grant.pub", tc.key), write("node.json", tc.state)
			before, _ := os.ReadDir(dir)
			err := ValidateInstall(config, key, node)
			if tc.reason == "" && err != nil {
				t.Fatal(err)
			}
			if tc.reason != "" && (err == nil || !strings.Contains(err.Error(), tc.reason)) {
				t.Fatalf("err = %v, want %q", err, tc.reason)
			}
			if after, _ := os.ReadDir(dir); len(after) != len(before) {
				t.Fatalf("validation wrote files: %v", after)
			}
		})
	}
	if err := ValidateInstall(filepath.Join(t.TempDir(), "absent.json"), "x", "y"); err == nil {
		t.Fatal("accepted a missing config")
	}
}
