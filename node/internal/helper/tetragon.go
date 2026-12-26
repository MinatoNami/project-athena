package helper

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	DefaultTetragonPolicyDir = "/etc/tetragon/tetragon.tp.d"
	tetragonAPIVersion       = "cilium.io/v1alpha1"
	tetragonKind             = "TracingPolicy"
	maxPolicyBytes           = 64 << 10
	policyFilePrefix         = "athena-"
	policyFileSuffix         = ".yaml"
)

var (
	policyNamePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	digestPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	policyHooks       = []string{"kprobes", "tracepoints", "uprobes", "lsmhooks"}
	observeActions    = map[string]bool{"Post": true}
	enforcingActions  = map[string]bool{
		"Sigkill": true, "Signal": true, "Override": true, "NotifyEnforcer": true, "Set": true,
	}
)

type TetragonPolicies struct {
	Run    Runner
	Dir    string
	Remove bool
}

type policyParams struct {
	PolicyID      string          `json:"policy_id"`
	PolicyName    string          `json:"policy_name"`
	PolicyVersion int             `json:"policy_version"`
	ContentHash   string          `json:"content_hash"`
	Mode          string          `json:"mode"`
	Document      json.RawMessage `json:"document"`
	Replaces      *string         `json:"replaces"`
}

type policyOp struct {
	t         *TetragonPolicies
	name      string
	digest    string
	replaces  string
	canonical []byte
	path      string
}

type policySnapshot struct {
	Present bool   `json:"present"`
	Content string `json:"content,omitempty"`
	Loaded  bool   `json:"loaded"`
}

func (t *TetragonPolicies) dir() string {
	if t.Dir != "" {
		return t.Dir
	}
	return DefaultTetragonPolicyDir
}

func (t *TetragonPolicies) Prepare(_ string, raw json.RawMessage) (Operation, error) {
	var p policyParams
	if err := decodeParams(raw, &p, "policy_id", "policy_name", "policy_version",
		"content_hash", "mode", "document", "replaces"); err != nil {
		return nil, err
	}
	if !uuidPattern.MatchString(p.PolicyID) {
		return nil, refuse("policy_id is not a UUID")
	}
	if len(p.PolicyName) > 253 || !policyNamePattern.MatchString(p.PolicyName) {
		return nil, refuse("policy_name is not a DNS-1123 name")
	}
	if p.PolicyVersion < 1 {
		return nil, refuse("policy_version must be a positive integer")
	}
	if !digestPattern.MatchString(p.ContentHash) {
		return nil, refuse("content_hash must be a lowercase sha256 hex digest")
	}
	replaces := ""
	if p.Replaces != nil {
		if t.Remove {
			return nil, refuse("only an apply replaces a deployed policy")
		}
		if !digestPattern.MatchString(*p.Replaces) {
			return nil, refuse("replaces must be a lowercase sha256 hex digest or null")
		}
		replaces = *p.Replaces
	}
	if p.Mode != "observe" && p.Mode != "enforce" {
		return nil, refuse("mode is observe or enforce")
	}
	doc, err := decodeDocument(p.Document)
	if err != nil {
		return nil, err
	}
	var canonical bytes.Buffer
	if err := writeCanonical(&canonical, doc); err != nil {
		return nil, refuse("document is not plain JSON: %v", err)
	}
	if canonical.Len() > maxPolicyBytes {
		return nil, refuse("document is larger than %d bytes", maxPolicyBytes)
	}
	if digestOf(canonical.Bytes()) != p.ContentHash {
		return nil, refuse("content_hash is not the digest of the document")
	}
	if err := checkPolicy(doc, p.PolicyName, p.Mode); err != nil {
		return nil, err
	}
	return &policyOp{
		t: t, name: p.PolicyName, digest: p.ContentHash, replaces: replaces, canonical: canonical.Bytes(),
		path: filepath.Join(t.dir(), policyFilePrefix+p.PolicyName+policyFileSuffix),
	}, nil
}

func decodeDocument(raw json.RawMessage) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, refuse("document must be a TracingPolicy object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, refuse("document must be a single JSON object")
	}
	return doc, nil
}

func checkPolicy(doc map[string]any, name, mode string) error {
	if doc["apiVersion"] != tetragonAPIVersion {
		return refuse("apiVersion must be %s", tetragonAPIVersion)
	}
	if doc["kind"] != tetragonKind {
		return refuse("only a cluster-scoped TracingPolicy goes to a node")
	}
	metadata, _ := doc["metadata"].(map[string]any)
	if metadata == nil || metadata["name"] != name {
		return refuse("metadata.name must be the policy name")
	}
	spec, _ := doc["spec"].(map[string]any)
	if spec == nil {
		return refuse("document has no spec")
	}
	found, uprobe, err := policyActions(spec)
	if err != nil {
		return err
	}
	enforcing := false
	for action := range found {
		if !observeActions[action] && !enforcingActions[action] {
			return refuse("unsupported action %s", action)
		}
		enforcing = enforcing || enforcingActions[action]
	}
	if uprobe["Override"] {
		return refuse("uprobe Override is always refused")
	}
	enforcers := false
	if list, ok := spec["enforcers"].([]any); ok && len(list) > 0 {
		enforcers = true
	}
	if mode == "observe" && (enforcing || enforcers) {
		return refuse("an observe-mode policy emits only Post")
	}
	if mode == "enforce" && !enforcing && !enforcers {
		return refuse("an enforce-mode policy carries an enforcing action")
	}
	return nil
}

func policyActions(spec map[string]any) (map[string]bool, map[string]bool, error) {
	found, uprobe := map[string]bool{}, map[string]bool{}
	for _, kind := range policyHooks {
		value, present := spec[kind]
		if !present || value == nil {
			continue
		}
		hooks, ok := value.([]any)
		if !ok {
			return nil, nil, refuse("spec.%s must be a list", kind)
		}
		for _, h := range hooks {
			hook, _ := h.(map[string]any)
			selectors, _ := hook["selectors"].([]any)
			for _, s := range selectors {
				selector, ok := s.(map[string]any)
				if !ok {
					return nil, nil, refuse("a selector must be an object")
				}
				for _, key := range []string{"matchActions", "matchReturnActions"} {
					entries, _ := selector[key].([]any)
					for _, e := range entries {
						entry, _ := e.(map[string]any)
						name, ok := entry["action"].(string)
						if !ok {
							return nil, nil, refuse("every selector action names its action")
						}
						found[name] = true
						if kind == "uprobes" {
							uprobe[name] = true
						}
					}
				}
			}
		}
	}
	return found, uprobe, nil
}

func digestOf(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func writeCanonical(b *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(v))
	case json.Number:
		b.WriteString(v.String())
	case string:
		return writePythonString(b, v)
	case []any:
		b.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writePythonString(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := writeCanonical(b, v[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unexpected %T", value)
	}
	return nil
}

func writePythonString(b *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("a string is not valid UTF-8")
	}
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return nil
}

func (o *policyOp) Preflight() error {
	if !o.t.Run.Have("tetra") {
		return refuse("tetra is not installed on this node")
	}
	info, err := os.Stat(o.t.dir())
	if err != nil || !info.IsDir() {
		return refuse("the Tetragon policy directory %s does not exist", o.t.dir())
	}
	return nil
}

func (o *policyOp) read() (policySnapshot, error) {
	content, err := os.ReadFile(o.path)
	if errors.Is(err, os.ErrNotExist) {
		loaded, lerr := o.loaded()
		return policySnapshot{Loaded: loaded}, lerr
	}
	if err != nil {
		return policySnapshot{}, err
	}
	if len(content) > maxPolicyBytes {
		return policySnapshot{}, refuse("%s is larger than %d bytes", o.path, maxPolicyBytes)
	}
	loaded, err := o.loaded()
	return policySnapshot{Present: true, Content: string(content), Loaded: loaded}, err
}

func (o *policyOp) Snapshot() (json.RawMessage, error) {
	snap, err := o.read()
	if err != nil {
		return nil, err
	}
	if o.t.Remove && (!snap.Present || digestOf([]byte(snap.Content)) != o.digest) {
		return nil, refuse("the policy on this node is not the version the grant names")
	}
	if !o.t.Remove && !snap.Present && snap.Loaded {
		return nil, refuse("%s is loaded but not from Athena's policy file", o.name)
	}
	if !o.t.Remove {
		current := ""
		if snap.Present {
			current = digestOf([]byte(snap.Content))
		}
		if current != o.replaces {
			return nil, refuse("the policy on this node is not the one the grant replaces")
		}
	}
	return mustJSON(snap), nil
}

func (o *policyOp) Apply() error {
	if o.t.Remove {
		return o.unload(true)
	}
	return o.install(o.canonical)
}

func (o *policyOp) install(content []byte) error {
	if err := o.unload(false); err != nil {
		return err
	}
	if err := writeFileAtomic(o.path, content); err != nil {
		return err
	}
	_, err := o.t.Run.Run("tetra", "tracingpolicy", "add", o.path)
	return err
}

func (o *policyOp) unload(removeFile bool) error {
	loaded, err := o.loaded()
	if err != nil {
		return err
	}
	if loaded {
		if _, err := o.t.Run.Run("tetra", "tracingpolicy", "delete", o.name); err != nil {
			return err
		}
	}
	if removeFile {
		if err := os.Remove(o.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (o *policyOp) Verify(json.RawMessage) (bool, error) {
	snap, err := o.read()
	if err != nil {
		return false, err
	}
	if o.t.Remove {
		return !snap.Present && !snap.Loaded, nil
	}
	return snap.Present && snap.Loaded && digestOf([]byte(snap.Content)) == o.digest, nil
}

func readPolicySnapshot(snapshot json.RawMessage) (policySnapshot, error) {
	var before policySnapshot
	if err := json.Unmarshal(snapshot, &before); err != nil {
		return before, fmt.Errorf("the policy snapshot is unreadable: %w", err)
	}
	return before, nil
}

// CheckRollback allows a rollback only while the node still holds what this grant
// left there. An apply or rollback that was interrupted leaves either the grant's
// file or the snapshot's, so both count.
func (o *policyOp) CheckRollback(entry *JournalEntry, later []*JournalEntry) error {
	before, err := readPolicySnapshot(entry.Snapshot)
	if err != nil {
		return err
	}
	now, err := o.read()
	if err != nil {
		return err
	}
	if now == before {
		return nil
	}
	// A later grant can put the same document back, so the hash alone does not
	// show whose policy this is.
	for _, other := range later {
		var p policyParams
		if other.Action != ActionSensorPolicyApply && other.Action != ActionSensorPolicyRemove {
			continue
		}
		if json.Unmarshal(other.Parameters, &p) != nil || p.PolicyName == o.name {
			return refuse("a later grant changed %s on this node; nothing was rolled back", o.name)
		}
	}
	applied := policySnapshot{Present: !o.t.Remove}
	if applied.Present {
		applied.Content = string(o.canonical)
	}
	for _, own := range []policySnapshot{applied, before} {
		if now.Present == own.Present && now.Content == own.Content && (now.Present || !now.Loaded) {
			return nil
		}
	}
	return refuse("the policy on this node is not the one this grant left; nothing was rolled back")
}

func (o *policyOp) Rollback(snapshot json.RawMessage) error {
	before, err := readPolicySnapshot(snapshot)
	if err != nil {
		return err
	}
	if now, err := o.read(); err == nil && now == before {
		return nil
	}
	if before.Present {
		if err := o.install([]byte(before.Content)); err != nil {
			return err
		}
		if !before.Loaded {
			if err := o.unload(false); err != nil {
				return err
			}
		}
	} else if err := o.unload(true); err != nil {
		return err
	}
	after, err := o.read()
	if err != nil {
		return err
	}
	if after.Present != before.Present || after.Content != before.Content || after.Loaded != before.Loaded {
		return fmt.Errorf("%s did not return to its snapshot", o.name)
	}
	return nil
}

type tetraList struct {
	Policies []struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"policies"`
}

func (o *policyOp) loaded() (bool, error) {
	out, err := o.t.Run.Run("tetra", "tracingpolicy", "list", "--output", "json")
	if err != nil {
		return false, err
	}
	var list tetraList
	if strings.TrimSpace(out) == "" {
		return false, nil
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return false, fmt.Errorf("tetra tracingpolicy list is unreadable: %w", err)
	}
	for _, p := range list.Policies {
		if p.Name == o.name && p.Namespace == "" {
			return true, nil
		}
	}
	return false, nil
}

func writeFileAtomic(path string, content []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".athena-policy-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
