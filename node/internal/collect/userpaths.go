package collect

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	MaxUserPaths     = 64
	MaxUserPathBytes = 512
)

var UserPathsFile = "/etc/athena-node/user-paths"

var userPathPattern = regexp.MustCompile(`^/(home/[A-Za-z0-9._-]+|root)(/[A-Za-z0-9._-]+)+$`)

func ValidUserPath(path string) error {
	if len(path) > MaxUserPathBytes || !userPathPattern.MatchString(path) || filepath.Clean(path) != path {
		return fmt.Errorf("per-user path %q is not a canonical file path under /home/<user> or /root", path)
	}
	if agentConfigFormat(path) == "" {
		return fmt.Errorf("per-user path %q is not a .json or .toml agent config", path)
	}
	return nil
}

func normaliseUserPaths(paths []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, p := range paths {
		if err := ValidUserPath(p); err != nil {
			return nil, err
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > MaxUserPaths {
		return nil, fmt.Errorf("%d per-user paths listed, at most %d allowed", len(out), MaxUserPaths)
	}
	sort.Strings(out)
	return out, nil
}

func LocalUserPaths() ([]string, error) {
	f, err := os.Open(UserPathsFile)
	if errors.Is(err, fs.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", UserPathsFile, err)
	}
	defer f.Close()
	var paths []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		paths = append(paths, line)
		if len(paths) > MaxUserPaths {
			return nil, fmt.Errorf("%s lists more than %d paths", UserPathsFile, MaxUserPaths)
		}
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", UserPathsFile, err)
	}
	return normaliseUserPaths(paths)
}

func requestedUserPaths(args map[string]any) ([]string, error) {
	if raw, ok := args["user_paths"]; !ok || raw == nil {
		return []string{}, nil
	}
	paths, err := stringList(args, "user_paths")
	if err != nil {
		return nil, err
	}
	return normaliseUserPaths(paths)
}

func scanUserConfigs(report *AgentConfigReport, requested, local []string) {
	optedIn := map[string]bool{}
	for _, p := range local {
		optedIn[p] = true
	}
	for _, path := range requested {
		if !optedIn[path] {
			report.Errors = append(report.Errors, CollectError{Path: path, Reason: "not opted in on this host"})
			continue
		}
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if len(report.Configs) >= MaxAgentConfigFiles {
			report.Truncated = true
			return
		}
		report.UserPaths = append(report.UserPaths, path)
		report.Configs = append(report.Configs, readAgentConfig(path, agentConfigFormat(path)))
	}
}
