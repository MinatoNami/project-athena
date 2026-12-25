package helper

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	pythonHashedDocument = `{"apiVersion":"cilium.io/v1alpha1","kind":"TracingPolicy","metadata":{"annotations":{"note":"caf\u00e9 \"q\" \\ \n\t\u0001 <&> \u2028 \ud83d\ude00"},"name":"athena-x"},"spec":{"kprobes":[{"args":[{"index":0,"type":"string"}],"call":"sys_execve","selectors":[{"matchActions":[{"action":"Post"}],"matchArgs":[{"index":0,"operator":"Equal","values":["/tmp/x"]}]}],"syscall":true}]}}`
	pythonHash           = "4b9d4027d1a8cb1e5c036261bd1679843a9a22561feafc1882466b8136d0ecaf"
	testPolicyID         = "00000000-0000-4000-8000-000000000007"
)

type fakeTetra struct {
	calls   []string
	loaded  map[string]string
	missing bool
	failOn  string
}

func newFakeTetra() *fakeTetra { return &fakeTetra{loaded: map[string]string{}} }

func (f *fakeTetra) Have(name string) bool { return name == "tetra" && !f.missing }

func (f *fakeTetra) Run(name string, args ...string) (string, error) {
	call := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, call)
	if f.failOn != "" && strings.HasPrefix(call, f.failOn) {
		return "", fmt.Errorf("injected failure: %s", call)
	}
	if name != "tetra" || len(args) < 2 || args[0] != "tracingpolicy" {
		return "", fmt.Errorf("unexpected command %s", call)
	}
	switch args[1] {
	case "list":
		if len(args) != 4 || args[2] != "--output" || args[3] != "json" {
			return "", fmt.Errorf("unexpected list %s", call)
		}
		var list tetraList
		for policy := range f.loaded {
			list.Policies = append(list.Policies, struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			}{Name: policy})
		}
		raw, _ := json.Marshal(list)
		return string(raw), nil
	case "add":
		content, err := os.ReadFile(args[2])
		if err != nil {
			return "", err
		}
		var doc struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(content, &doc); err != nil {
			return "", err
		}
		if _, ok := f.loaded[doc.Metadata.Name]; ok {
			return "", fmt.Errorf("policy %s already exists", doc.Metadata.Name)
		}
		f.loaded[doc.Metadata.Name] = string(content)
		return "", nil
	case "delete":
		if _, ok := f.loaded[args[2]]; !ok {
			return "", fmt.Errorf("no policy %s", args[2])
		}
		delete(f.loaded, args[2])
		return "", nil
	}
	return "", fmt.Errorf("unexpected command %s", call)
}

func policyDocument(actions ...string) map[string]any {
	if len(actions) == 0 {
		actions = []string{"Post"}
	}
	list := []any{}
	for _, a := range actions {
		list = append(list, map[string]any{"action": a})
	}
	return map[string]any{
		"apiVersion": "cilium.io/v1alpha1",
		"kind":       "TracingPolicy",
		"metadata":   map[string]any{"name": "athena-block-exec"},
		"spec": map[string]any{"kprobes": []any{map[string]any{
			"call": "sys_execve", "syscall": true,
			"args": []any{map[string]any{"index": 0, "type": "string"}},
			"selectors": []any{map[string]any{
				"matchArgs": []any{map[string]any{
					"index": 0, "operator": "Equal", "values": []any{"/tmp/x"},
				}},
				"matchActions": list,
			}},
		}}},
	}
}

func policyParamsFor(t *testing.T, doc map[string]any, mode string) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(doc)
	parsed, err := decodeDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	var canonical bytes.Buffer
	if err := writeCanonical(&canonical, parsed); err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"policy_id": testPolicyID, "policy_name": "athena-block-exec", "policy_version": 1,
		"content_hash": digestOf(canonical.Bytes()), "mode": mode, "document": doc,
		"replaces": nil,
	}
}

func tetraRig(t *testing.T) (*rig, *fakeTetra, string) {
	t.Helper()
	r := newRig(t)
	tetra := newFakeTetra()
	dir := t.TempDir()
	for _, action := range []string{ActionSensorPolicyApply, ActionSensorPolicyRemove} {
		verb := r.helper.Verbs[action].(*TetragonPolicies)
		verb.Run, verb.Dir = tetra, dir
	}
	return r, tetra, dir
}

func TestCanonicalHashMatchesPython(t *testing.T) {
	doc, err := decodeDocument(json.RawMessage(pythonHashedDocument))
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := writeCanonical(&b, doc); err != nil {
		t.Fatal(err)
	}
	if got := digestOf(b.Bytes()); got != pythonHash {
		t.Fatalf("hash %s, want %s; canonical %s", got, pythonHash, b.String())
	}
}

func TestPolicyApplyWritesTheVerifiedDocumentAndLoadsIt(t *testing.T) {
	r, tetra, dir := tetraRig(t)
	params := policyParamsFor(t, policyDocument(), "observe")
	payload, sig := r.grant(ActionSensorPolicyApply, params, nil)
	resp := r.do(OpApply, payload, sig)
	if resp.Status != StatusVerified {
		t.Fatalf("apply: %+v", resp)
	}
	path := filepath.Join(dir, "athena-athena-block-exec.yaml")
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if digestOf(content) != params["content_hash"] {
		t.Fatal("the written policy is not the hashed document")
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	if _, ok := tetra.loaded["athena-block-exec"]; !ok {
		t.Fatal("policy not loaded")
	}
	for _, call := range tetra.calls {
		if !strings.HasPrefix(call, "tetra tracingpolicy ") {
			t.Fatalf("unexpected command %s", call)
		}
	}
	if verify := r.do(OpVerify, payload, sig); verify.Status != StatusVerified {
		t.Fatalf("verify: %+v", verify)
	}
	back := r.do(OpRollback, payload, sig)
	if back.Status != StatusRolledBack {
		t.Fatalf("rollback: %+v", back)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("rollback left the policy file")
	}
	if len(tetra.loaded) != 0 {
		t.Fatal("rollback left the policy loaded")
	}
}

func TestPolicyRemoveDeletesOnlyTheNamedVersionAndRollsBack(t *testing.T) {
	r, tetra, dir := tetraRig(t)
	params := policyParamsFor(t, policyDocument(), "observe")
	payload, sig := r.grant(ActionSensorPolicyRemove, params, nil)
	if resp := r.do(OpApply, payload, sig); resp.Status != StatusRefused ||
		!strings.Contains(resp.Reason, "not the version") {
		t.Fatalf("remove without the policy: %+v", resp)
	}

	add, addSig := r.grant(ActionSensorPolicyApply, params, nil)
	if resp := r.do(OpApply, add, addSig); resp.Status != StatusVerified {
		t.Fatalf("apply: %+v", resp)
	}
	payload, sig = r.grant(ActionSensorPolicyRemove, params, nil)
	if resp := r.do(OpApply, payload, sig); resp.Status != StatusVerified {
		t.Fatalf("remove: %+v", resp)
	}
	path := filepath.Join(dir, "athena-athena-block-exec.yaml")
	if _, err := os.Stat(path); !os.IsNotExist(err) || len(tetra.loaded) != 0 {
		t.Fatal("remove left the policy behind")
	}
	if resp := r.do(OpRollback, payload, sig); resp.Status != StatusRolledBack {
		t.Fatalf("rollback: %+v", resp)
	}
	content, err := os.ReadFile(path)
	if err != nil || digestOf(content) != params["content_hash"] {
		t.Fatal("rollback did not restore the policy file")
	}
	if _, ok := tetra.loaded["athena-block-exec"]; !ok {
		t.Fatal("rollback did not reload the policy")
	}
}

func TestPolicyApplyRefusesTamperingAndEnforcementInObserveMode(t *testing.T) {
	r, _, _ := tetraRig(t)
	cases := map[string]func() map[string]any{
		"digest": func() map[string]any {
			p := policyParamsFor(t, policyDocument(), "observe")
			p["content_hash"] = strings.Repeat("0", 64)
			return p
		},
		"only Post":   func() map[string]any { return policyParamsFor(t, policyDocument("Sigkill"), "observe") },
		"enforcing":   func() map[string]any { return policyParamsFor(t, policyDocument(), "enforce") },
		"unsupported": func() map[string]any { return policyParamsFor(t, policyDocument("GetUrl"), "enforce") },
		"DNS-1123": func() map[string]any {
			p := policyParamsFor(t, policyDocument(), "observe")
			p["policy_name"] = "../x"
			return p
		},
		"metadata.name": func() map[string]any {
			p := policyParamsFor(t, policyDocument(), "observe")
			p["policy_name"] = "other"
			return p
		},
		"observe or": func() map[string]any {
			p := policyParamsFor(t, policyDocument(), "observe")
			p["mode"] = "audit"
			return p
		},
		"exactly": func() map[string]any {
			p := policyParamsFor(t, policyDocument(), "observe")
			p["shell"] = "x"
			return p
		},
		"replaces must": func() map[string]any {
			p := policyParamsFor(t, policyDocument(), "observe")
			p["replaces"] = "x"
			return p
		},
		"cluster-scoped": func() map[string]any {
			doc := policyDocument()
			doc["kind"] = "TracingPolicyNamespaced"
			return policyParamsFor(t, doc, "observe")
		},
		"uprobe Override": func() map[string]any {
			doc := policyDocument("Override")
			spec := doc["spec"].(map[string]any)
			spec["uprobes"], spec["kprobes"] = spec["kprobes"], nil
			return policyParamsFor(t, doc, "enforce")
		},
	}
	for want, build := range cases {
		payload, sig := r.grant(ActionSensorPolicyApply, build(), nil)
		resp := r.do(OpApply, payload, sig)
		if resp.Status != StatusRefused || !strings.Contains(resp.Reason, want) {
			t.Errorf("%s: %+v", want, resp)
		}
	}
	payload, sig := r.grant(ActionSensorPolicyApply, policyParamsFor(t, policyDocument("Post", "Sigkill"), "enforce"), nil)
	if resp := r.do(OpApply, payload, sig); resp.Status != StatusVerified {
		t.Fatalf("enforce: %+v", resp)
	}
}

func TestPolicyApplyCompensatesWhenTetraFails(t *testing.T) {
	r, tetra, dir := tetraRig(t)
	tetra.failOn = "tetra tracingpolicy add"
	payload, sig := r.grant(ActionSensorPolicyApply, policyParamsFor(t, policyDocument(), "observe"), nil)
	resp := r.do(OpApply, payload, sig)
	if resp.Status != StatusRolledBack {
		t.Fatalf("apply: %+v", resp)
	}
	if _, err := os.Stat(filepath.Join(dir, "athena-athena-block-exec.yaml")); !os.IsNotExist(err) {
		t.Fatal("compensation left the policy file")
	}
}

func TestPolicyApplyRefusesWithoutTetraOrAForeignLoadedPolicy(t *testing.T) {
	r, tetra, _ := tetraRig(t)
	tetra.missing = true
	params := policyParamsFor(t, policyDocument(), "observe")
	payload, sig := r.grant(ActionSensorPolicyApply, params, nil)
	if resp := r.do(OpApply, payload, sig); resp.Status != StatusRefused || !strings.Contains(resp.Reason, "not installed") {
		t.Fatalf("no tetra: %+v", resp)
	}
	tetra.missing = false
	tetra.loaded["athena-block-exec"] = "{}"
	payload, sig = r.grant(ActionSensorPolicyApply, params, nil)
	if resp := r.do(OpApply, payload, sig); resp.Status != StatusRefused || !strings.Contains(resp.Reason, "not from Athena") {
		t.Fatalf("foreign policy: %+v", resp)
	}
}

func TestPolicyApplyReplacesOnlyTheHashTheGrantNames(t *testing.T) {
	r, _, dir := tetraRig(t)
	path := filepath.Join(dir, "athena-athena-block-exec.yaml")
	onDisk := func() any {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return digestOf(content)
	}
	first := policyParamsFor(t, policyDocument("Post", "Sigkill"), "enforce")
	second := policyParamsFor(t, policyDocument(), "observe")

	first["replaces"] = second["content_hash"]
	payload, sig := r.grant(ActionSensorPolicyApply, first, nil)
	if resp := r.do(OpApply, payload, sig); resp.Status != StatusRefused {
		t.Fatalf("replace with nothing installed: %+v", resp)
	}
	first["replaces"] = nil
	payload, sig = r.grant(ActionSensorPolicyApply, first, nil)
	if resp := r.do(OpApply, payload, sig); resp.Status != StatusVerified {
		t.Fatalf("apply: %+v", resp)
	}

	for _, replaces := range []any{nil, strings.Repeat("0", 64)} {
		second["replaces"] = replaces
		payload, sig = r.grant(ActionSensorPolicyApply, second, nil)
		resp := r.do(OpApply, payload, sig)
		if resp.Status != StatusRefused || !strings.Contains(resp.Reason, "not the one the grant replaces") {
			t.Fatalf("replaces %v: %+v", replaces, resp)
		}
		if onDisk() != first["content_hash"] {
			t.Fatal("a refused apply changed the policy")
		}
	}

	second["replaces"] = first["content_hash"]
	payload, sig = r.grant(ActionSensorPolicyApply, second, nil)
	if resp := r.do(OpApply, payload, sig); resp.Status != StatusVerified || onDisk() != second["content_hash"] {
		t.Fatalf("named replacement: %+v", resp)
	}
	if resp := r.do(OpRollback, payload, sig); resp.Status != StatusRolledBack || onDisk() != first["content_hash"] {
		t.Fatalf("rollback: %+v", resp)
	}

	second["replaces"] = first["content_hash"]
	payload, sig = r.grant(ActionSensorPolicyRemove, second, nil)
	if resp := r.do(OpApply, payload, sig); resp.Status != StatusRefused || !strings.Contains(resp.Reason, "only an apply") {
		t.Fatalf("remove with replaces: %+v", resp)
	}
}
