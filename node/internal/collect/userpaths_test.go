package collect

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestValidUserPathAcceptsOnlyListedConfigFiles(t *testing.T) {
	good := []string{"/home/alice/.claude.json", "/home/alice/.cursor/mcp.json", "/root/.codex/config.toml"}
	for _, p := range good {
		if err := ValidUserPath(p); err != nil {
			t.Errorf("%s refused: %v", p, err)
		}
	}
	bad := []string{
		"/home/alice", "/home/alice/.bashrc", "/home/alice/../../etc/x.json", "/home/alice//x.json",
		"/home/alice/a b.json", "/home/alice/a:/etc/x.json", "/home/alice/%h.json", "/etc/mcp/x.json",
		"/run/user/1000/x.json", "home/alice/x.json", "/home/" + strings.Repeat("a", 600) + "/x.json",
	}
	for _, p := range bad {
		if ValidUserPath(p) == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestLocalUserPathsReadsTheOptInList(t *testing.T) {
	dir := t.TempDir()
	old := UserPathsFile
	t.Cleanup(func() { UserPathsFile = old })

	UserPathsFile = filepath.Join(dir, "absent")
	got, err := LocalUserPaths()
	if err != nil || len(got) != 0 {
		t.Fatalf("missing list should mean no opt-in, got %v %v", got, err)
	}

	UserPathsFile = filepath.Join(dir, "user-paths")
	writeFile(t, UserPathsFile, []byte("/root/b.json\n\n  /home/alice/.claude.json \n/root/b.json\n"))
	got, err = LocalUserPaths()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/home/alice/.claude.json", "/root/b.json"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}

	writeFile(t, UserPathsFile, []byte("/home/alice/.ssh/id_ed25519\n"))
	if _, err := LocalUserPaths(); err == nil {
		t.Fatal("an invalid opt-in entry must fail rather than be skipped")
	}
}

func TestRequestedUserPathsMustBeValid(t *testing.T) {
	if got, err := requestedUserPaths(map[string]any{}); err != nil || len(got) != 0 {
		t.Fatalf("no request should mean no per-user paths, got %v %v", got, err)
	}
	if _, err := requestedUserPaths(map[string]any{"user_paths": []any{"/etc/shadow"}}); err == nil {
		t.Fatal("a system path must not be accepted as a per-user path")
	}
	if _, err := requestedUserPaths(map[string]any{"user_paths": "x"}); err == nil {
		t.Fatal("a non-list must be refused")
	}
}

func TestOnlyPathsOptedInOnTheHostAreRead(t *testing.T) {
	report := AgentConfigReport{UserPaths: []string{}, Configs: []AgentConfig{}, Errors: []CollectError{}}
	scanUserConfigs(&report,
		[]string{"/home/alice/.absent-athena-test.json", "/home/mallory/.claude.json"},
		[]string{"/home/alice/.absent-athena-test.json"})
	if len(report.Configs) != 0 || len(report.UserPaths) != 0 {
		t.Fatalf("a missing opted-in file is skipped, got %+v", report)
	}
	if len(report.Errors) != 1 || report.Errors[0].Path != "/home/mallory/.claude.json" ||
		report.Errors[0].Reason != "not opted in on this host" {
		t.Fatalf("a path core asks for but the host did not opt in must be an error, got %+v", report.Errors)
	}
}

func TestAgentConfigsWithoutUserPathsNeverReadsTheOptInList(t *testing.T) {
	old := UserPathsFile
	t.Cleanup(func() { UserPathsFile = old })
	dir := t.TempDir()
	UserPathsFile = filepath.Join(dir, "user-paths")
	if err := os.WriteFile(UserPathsFile, []byte("not a path\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AgentConfigs(map[string]any{}); err != nil {
		t.Fatalf("system-wide collection must not depend on the opt-in list: %v", err)
	}
	if _, err := AgentConfigs(map[string]any{"user_paths": []any{"/root/.claude.json"}}); err == nil {
		t.Fatal("a broken opt-in list must fail a per-user collection")
	}
}
