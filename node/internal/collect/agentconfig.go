package collect

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	MaxAgentConfigFiles = 128
	MaxAgentConfigBytes = 1 << 20
	MaxServerNames      = 64
	MaxServerNameBytes  = 128
)

var AgentConfigDirs = []string{
	"/etc/claude-code",
	"/etc/codex",
	"/etc/gemini-cli",
	"/etc/mcp",
	"/etc/cursor",
	"/etc/opt/claude-code",
}

var agentConfigSuffixes = []string{".json", ".toml"}

type AgentConfig struct {
	Path        string   `json:"path"`
	SHA256      string   `json:"sha256,omitempty"`
	Size        int64    `json:"size"`
	Format      string   `json:"format"`
	ServerNames []string `json:"server_names"`
	NamesCapped bool     `json:"names_capped,omitempty"`
	ParseError  string   `json:"parse_error,omitempty"`
	Unread      string   `json:"unread,omitempty"`
}

type AgentConfigReport struct {
	Dirs      []string       `json:"dirs"`
	UserPaths []string       `json:"user_paths"`
	Configs   []AgentConfig  `json:"configs"`
	Errors    []CollectError `json:"errors"`
	Truncated bool           `json:"truncated"`
}

func AgentConfigs(args map[string]any) (AgentConfigReport, error) {
	requested, err := requestedUserPaths(args)
	if err != nil {
		return AgentConfigReport{}, err
	}
	report := scanAgentConfigDirs(AgentConfigDirs)
	if len(requested) == 0 || report.Truncated {
		return report, nil
	}
	local, err := LocalUserPaths()
	if err != nil {
		return AgentConfigReport{}, err
	}
	scanUserConfigs(&report, requested, local)
	return report, nil
}

func scanAgentConfigDirs(dirs []string) AgentConfigReport {
	report := AgentConfigReport{Dirs: dirs, UserPaths: []string{}, Configs: []AgentConfig{}, Errors: []CollectError{}}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			report.Errors = append(report.Errors, CollectError{Path: dir, Reason: errorReason(err)})
			continue
		}
		for _, e := range entries {
			format := agentConfigFormat(e.Name())
			if format == "" {
				continue
			}
			if len(report.Configs) >= MaxAgentConfigFiles {
				report.Truncated = true
				return report
			}
			report.Configs = append(report.Configs, readAgentConfig(filepath.Join(dir, e.Name()), format))
		}
	}
	return report
}

func agentConfigFormat(name string) string {
	for _, suffix := range agentConfigSuffixes {
		if strings.HasSuffix(name, suffix) {
			return strings.TrimPrefix(suffix, ".")
		}
	}
	return ""
}

func readAgentConfig(path, format string) AgentConfig {
	out := AgentConfig{Path: path, Format: format, ServerNames: []string{}}
	info, err := os.Lstat(path)
	if err != nil {
		out.Unread = errorReason(err)
		return out
	}
	out.Size = info.Size()
	if !info.Mode().IsRegular() {
		out.Unread = "not a regular file"
		return out
	}
	data, err := readCapped(path, info, MaxAgentConfigBytes)
	if err != nil {
		out.Unread = errorReason(err)
		return out
	}
	out.SHA256 = sha256Hex(data)
	var names []string
	switch format {
	case "json":
		names, err = jsonServerNames(data)
	case "toml":
		names, err = tomlServerNames(data)
	}
	if err != nil {
		out.ParseError = "not valid " + strings.ToUpper(format)
	}
	out.ServerNames, out.NamesCapped = capNames(names)
	return out
}

func jsonServerNames(data []byte) ([]string, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	names := objectKeys(doc["mcpServers"])
	names = append(names, objectKeys(doc["servers"])...)
	var mcp map[string]json.RawMessage
	if json.Unmarshal(doc["mcp"], &mcp) == nil {
		names = append(names, objectKeys(mcp["servers"])...)
	}
	return names, nil
}

func objectKeys(raw json.RawMessage) []string {
	var obj map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	return keys
}

const tomlParentKey = "mcp_servers"

// tomlServerNames lists the [mcp_servers.<name>] tables, reading each table header structurally so
// a quoted parent key such as ["mcp_servers".docs] names the same table. A header that mentions
// mcp_servers but cannot be read is an error: its server would otherwise be missing from a report
// that claims to be complete.
func tomlServerNames(data []byte) ([]string, error) {
	var names []string
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(make([]byte, 0, 64<<10), MaxAgentConfigBytes)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if !strings.HasPrefix(line, "[") {
			continue
		}
		keys, ok := tomlHeaderKeys(line)
		if !ok {
			if strings.Contains(line, tomlParentKey) {
				return nil, errors.New("unreadable mcp_servers table header")
			}
			continue
		}
		if len(keys) >= 2 && keys[0] == tomlParentKey {
			names = append(names, keys[1])
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	return names, nil
}

// tomlHeaderKeys decodes the dotted key of a [table] or [[array of tables]] header line.
func tomlHeaderKeys(line string) ([]string, bool) {
	rest, closing := line[1:], "]"
	if strings.HasPrefix(rest, "[") {
		rest, closing = rest[1:], "]]"
	}
	var keys []string
	for {
		rest = strings.TrimLeft(rest, " \t")
		key, tail, ok := tomlKey(rest)
		if !ok {
			return nil, false
		}
		keys = append(keys, key)
		rest = strings.TrimLeft(tail, " \t")
		switch {
		case strings.HasPrefix(rest, "."):
			rest = rest[1:]
		case strings.HasPrefix(rest, closing):
			rest = strings.TrimSpace(rest[len(closing):])
			return keys, rest == "" || strings.HasPrefix(rest, "#")
		default:
			return nil, false
		}
	}
}

func tomlKey(s string) (key, tail string, ok bool) {
	if s == "" {
		return "", "", false
	}
	switch s[0] {
	case '\'':
		end := strings.IndexByte(s[1:], '\'')
		if end < 0 {
			return "", "", false
		}
		return s[1 : 1+end], s[end+2:], true
	case '"':
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' {
				i++
			} else if s[i] == '"' {
				decoded, err := strconv.Unquote(s[:i+1])
				return decoded, s[i+1:], err == nil
			}
		}
		return "", "", false
	}
	end := 0
	for end < len(s) && (s[end] == '_' || s[end] == '-' || s[end] >= '0' && s[end] <= '9' ||
		s[end] >= 'a' && s[end] <= 'z' || s[end] >= 'A' && s[end] <= 'Z') {
		end++
	}
	return s[:end], s[end:], end > 0
}

func capNames(names []string) ([]string, bool) {
	seen := map[string]bool{}
	out := []string{}
	for _, n := range names {
		n = truncateUTF8(strings.ToValidUTF8(n, "?"), MaxServerNameBytes)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	if len(out) > MaxServerNames {
		return out[:MaxServerNames], true
	}
	return out, false
}

func truncateUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
