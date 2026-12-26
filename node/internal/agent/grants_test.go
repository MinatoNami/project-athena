package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MinatoNami/project-athena/node/internal/client"
)

type fakeCore struct {
	revoked         []string
	submitted       []client.GrantResult
	dropNext        int
	failRevocations int
}

func (f *fakeCore) handler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/nodes/grant-revocations":
		if f.failRevocations > 0 {
			f.failRevocations--
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"revoked": f.revoked})
	case "/api/v1/nodes/grant-results":
		var got client.GrantResult
		_ = json.NewDecoder(r.Body).Decode(&got)
		if f.dropNext > 0 {
			f.dropNext--
			http.Error(w, "lost", http.StatusBadGateway)
			return
		}
		f.submitted = append(f.submitted, got)
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true})
	default:
		http.NotFound(w, r)
	}
}

func fakeHelper(t *testing.T, reply map[string]any, seen chan<- helperRequest) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "h.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var req helperRequest
			_ = json.NewDecoder(conn).Decode(&req)
			seen <- req
			_ = json.NewEncoder(conn).Encode(reply)
			conn.Close()
		}
	}()
	return path
}

func helperThatHangsUp(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "h.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var req helperRequest
			_ = json.NewDecoder(conn).Decode(&req)
			conn.Close()
		}
	}()
	return path
}

func signedGrantTask(t *testing.T, corePriv ed25519.PrivateKey, args map[string]any) client.Task {
	t.Helper()
	raw, _ := json.Marshal(args)
	task := client.Task{
		TaskID: "7a6b0000-0000-4000-8000-000000000001", Capability: HelperCapability, Args: raw,
		IssuedAt:  time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt: time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339Nano),
		Nonce:     "n-1",
	}
	canonical, err := client.CanonicalJSON(map[string]any{
		"task_id": task.TaskID, "capability": task.Capability, "args": args,
		"issued_at": task.IssuedAt, "expires_at": task.ExpiresAt, "nonce": task.Nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	task.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(corePriv, canonical))
	return task
}

func setup(t *testing.T, core *fakeCore) (*client.Client, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(core.handler))
	t.Cleanup(server.Close)
	nodePub, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	corePub, corePriv, _ := ed25519.GenerateKey(rand.Reader)
	c := client.New(server.URL, "6f1c1d2e-0000-4000-8000-000000000001", nodePriv, corePub, "test")
	return c, nodePub, corePriv
}

func decodeSubmitted(t *testing.T, nodePub ed25519.PublicKey, got client.GrantResult) map[string]any {
	t.Helper()
	sig, _ := base64.StdEncoding.DecodeString(got.Signature)
	if !ed25519.Verify(nodePub, []byte(got.Payload), sig) {
		t.Fatal("the grant result is not signed by the node key")
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(got.Payload), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestAGrantTaskIsRelayedVerbatimAndTheResultIsSigned(t *testing.T) {
	core := &fakeCore{revoked: []string{"00000000-0000-4000-8000-000000000009"}}
	c, nodePub, corePriv := setup(t, core)
	seen := make(chan helperRequest, 1)
	socket := fakeHelper(t, map[string]any{"status": "verified", "op": "apply", "steps": []string{"snapshot", "apply", "verify"}}, seen)
	payload := `{"action":"host.service_stop","grant_id":"g-1","note":"caf\u00e9"}`
	task := signedGrantTask(t, corePriv, map[string]any{
		"op": "apply", "grant_id": "g-1", "grant_payload": payload, "grant_signature": "c2ln",
	})

	if err := handleGrantTask(c, task, socket, noOutcomes(t)); err != nil {
		t.Fatal(err)
	}
	req := <-seen
	if req.GrantPayload != payload || req.GrantSignature != "c2ln" || req.Op != "apply" {
		t.Fatalf("grant was not relayed verbatim: %+v", req)
	}
	if len(req.Revoked) != 1 || req.Revoked[0] != core.revoked[0] {
		t.Fatalf("revocations not passed: %v", req.Revoked)
	}
	body := decodeSubmitted(t, nodePub, core.submitted[0])
	if body["task_id"] != task.TaskID || body["node_id"] != c.NodeID || body["grant_id"] != "g-1" || body["op"] != "apply" {
		t.Fatalf("result is not bound to the task: %v", body)
	}
	if body["helper"].(map[string]any)["status"] != "verified" {
		t.Fatalf("helper outcome lost: %v", body)
	}
}

func TestAnEnvelopeCoreDidNotSignNeverReachesTheHelper(t *testing.T) {
	core := &fakeCore{}
	c, nodePub, _ := setup(t, core)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	seen := make(chan helperRequest, 1)
	socket := fakeHelper(t, map[string]any{"status": "verified"}, seen)
	task := signedGrantTask(t, stranger, map[string]any{
		"op": "apply", "grant_id": "g-1", "grant_payload": "{}", "grant_signature": "c2ln",
	})
	if err := handleGrantTask(c, task, socket, noOutcomes(t)); err != nil {
		t.Fatal(err)
	}
	select {
	case req := <-seen:
		t.Fatalf("helper was called: %+v", req)
	default:
	}
	body := decodeSubmitted(t, nodePub, core.submitted[0])
	if body["helper"].(map[string]any)["status"] != "refused" {
		t.Fatalf("%v", body)
	}
}

func noOutcomes(t *testing.T) *outcomes {
	t.Helper()
	results, err := openOutcomes(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return results
}

func TestADroppedResultIsResentWithoutRunningTheTaskAgain(t *testing.T) {
	core := &fakeCore{dropNext: 1}
	c, nodePub, corePriv := setup(t, core)
	seen := make(chan helperRequest, 2)
	socket := fakeHelper(t, map[string]any{"status": "rolled_back"}, seen)
	args := map[string]any{
		"op": "rollback", "grant_id": "g-1", "grant_payload": "{}", "grant_signature": "c2ln",
	}
	dir := t.TempDir()
	results, err := openOutcomes(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := handleGrantTask(c, signedGrantTask(t, corePriv, args), socket, results); err == nil {
		t.Fatal("the dropped submission was not reported")
	}

	restarted, err := openOutcomes(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := handleGrantTask(c, signedGrantTask(t, corePriv, args), socket, restarted); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 {
		t.Fatalf("the helper was called %d times", len(seen))
	}
	body := decodeSubmitted(t, nodePub, core.submitted[0])
	if body["helper"].(map[string]any)["status"] != "rolled_back" {
		t.Fatalf("%v", body)
	}
	if after, _ := openOutcomes(dir); len(after.saved) != 0 {
		t.Fatalf("kept an accepted result: %v", after.saved)
	}
}

func TestAnUnavailableHelperReportsNothingUntilADeliveryReachesIt(t *testing.T) {
	absent := func(t *testing.T) string { return filepath.Join(t.TempDir(), "absent.sock") }
	cases := map[string]struct {
		core  *fakeCore
		first func(t *testing.T) string
	}{
		"helper down": {&fakeCore{}, absent},
		"reply lost":  {&fakeCore{}, helperThatHangsUp},
		"revocation list fetch failed": {&fakeCore{failRevocations: 1}, func(t *testing.T) string {
			return fakeHelper(t, map[string]any{"status": "rolled_back"}, make(chan helperRequest, 1))
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c, nodePub, corePriv := setup(t, tc.core)
			results := noOutcomes(t)
			args := map[string]any{
				"op": "rollback", "grant_id": "g-1", "grant_payload": "{}", "grant_signature": "c2ln",
			}
			if err := handleGrantTask(c, signedGrantTask(t, corePriv, args), tc.first(t), results); err != nil {
				t.Fatal(err)
			}
			if len(tc.core.submitted) != 0 {
				t.Fatalf("an unavailable helper ended the task: %s", tc.core.submitted[0].Payload)
			}

			seen := make(chan helperRequest, 1)
			socket := fakeHelper(t, map[string]any{"status": "rolled_back"}, seen)
			if err := handleGrantTask(c, signedGrantTask(t, corePriv, args), socket, results); err != nil {
				t.Fatal(err)
			}
			if len(seen) != 1 || len(tc.core.submitted) != 1 {
				t.Fatalf("helper calls %d, results %d", len(seen), len(tc.core.submitted))
			}
			body := decodeSubmitted(t, nodePub, tc.core.submitted[0])
			if body["helper"].(map[string]any)["status"] != "rolled_back" {
				t.Fatalf("%v", body)
			}
		})
	}
}

func TestSavedResultsAreBoundedInTimeAndSurviveACorruptFile(t *testing.T) {
	dir := t.TempDir()
	results, _ := openOutcomes(dir)
	now := time.Now()
	_ = results.put(client.GrantResult{TaskID: "old"}, now.Add(-outcomeRetention-time.Minute))
	_ = results.put(client.GrantResult{TaskID: "new"}, now)
	if _, ok := results.get("old"); ok || len(results.saved) != 1 {
		t.Fatalf("saved %v", results.saved)
	}
	if err := os.WriteFile(filepath.Join(dir, "grant-results.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := openOutcomes(dir)
	if err == nil {
		t.Fatal("a corrupt file was not reported")
	}
	if err := reopened.put(client.GrantResult{TaskID: "next"}, now); err != nil {
		t.Fatal(err)
	}
}
