package helper

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	testNode  = "6f1c1d2e-0000-4000-8000-000000000001"
	otherNode = "6f1c1d2e-0000-4000-8000-000000000002"
	coreIP    = "198.51.100.10"
)

var testNow = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

type rig struct {
	t       *testing.T
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	run     *fakeRunner
	docker  *fakeDocker
	dir     string
	helper  *Helper
	counter int
	now     time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	r := &rig{t: t, pub: pub, priv: priv, run: newFakeRunner(), dir: t.TempDir(), now: testNow}
	r.docker = &fakeDocker{containers: map[string]*ContainerInfo{
		"web": {ID: "aaaaaaaaaaaa1", Name: "/web", Labels: map[string]string{},
			Networks: map[string]Endpoint{"frontend": {Aliases: []string{"web"}}, "backend": {}}},
		"athena-api-1": {ID: "bbbbbbbbbbbb2", Name: "/athena-api-1",
			Labels: map[string]string{composeProjectLabel: "athena"}, Networks: map[string]Endpoint{"athena-work": {}}},
		"sidecar": {ID: "cccccccccccc3", Name: "/sidecar",
			Labels: map[string]string{composeProjectLabel: "athena"}, Networks: map[string]Endpoint{"x": {}}},
		"hostnet": {ID: "dddddddddddd4", Name: "/hostnet", Labels: map[string]string{},
			Networks: map[string]Endpoint{"host": {}}},
	}}
	r.reopen()
	return r
}

func (r *rig) reopen() {
	r.t.Helper()
	store, err := OpenStore(r.dir)
	if err != nil {
		r.t.Fatalf("store: %v", err)
	}
	cfg := DefaultConfig()
	verbs := BuildVerbs(cfg, r.run, func() ([]string, error) { return []string{"core.example.test"}, nil }, r.docker)
	verbs[ActionFirewallBlock].(*Firewall).Resolve = func(host string) ([]net.IP, error) {
		if host == "core.example.test" {
			return []net.IP{net.ParseIP(coreIP)}, nil
		}
		return nil, fmt.Errorf("unknown host")
	}
	r.helper = &Helper{
		NodeID: testNode, GrantKey: r.pub, Verbs: verbs, Store: store,
		Clock: func() time.Time { return r.now },
	}
}

func (r *rig) grant(action string, params map[string]any, edit func(map[string]any)) (string, string) {
	return r.signedBy(r.priv, action, params, edit)
}

func (r *rig) signedBy(priv ed25519.PrivateKey, action string, params map[string]any, edit func(map[string]any)) (string, string) {
	r.counter++
	body := map[string]any{
		"grant_id":         fmt.Sprintf("00000000-0000-4000-8000-%012d", r.counter),
		"change_record_id": "11111111-0000-4000-8000-000000000000",
		"action":           action,
		"target":           NodeTargetPrefix + testNode,
		"parameters":       params,
		"approver":         "user:22222222-0000-4000-8000-000000000000",
		"dry_run_hash":     strings.Repeat("a", 64),
		"issued_at":        r.now.Add(-time.Minute).Format("2006-01-02T15:04:05.000000+00:00"),
		"expires_at":       r.now.Add(4 * time.Minute).Format("2006-01-02T15:04:05.000000+00:00"),
		"nonce":            fmt.Sprintf("nonce-%d", r.counter),
		"key_id":           KeyFingerprint(r.pub),
	}
	if edit != nil {
		edit(body)
	}
	payload, err := json.Marshal(body)
	if err != nil {
		r.t.Fatal(err)
	}
	return string(payload), base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
}

func (r *rig) do(op, payload, sig string, revoked ...string) Response {
	return r.helper.Handle(Request{Op: op, GrantPayload: payload, GrantSignature: sig, Revoked: revoked})
}

func block(address string) map[string]any {
	return map[string]any{"cidr": address, "direction": "inbound"}
}

func expectStatus(t *testing.T, resp Response, status, reason string) {
	t.Helper()
	if resp.Status != status {
		t.Fatalf("status = %s (%s), want %s", resp.Status, resp.Reason, status)
	}
	if reason != "" && !strings.Contains(resp.Reason, reason) {
		t.Fatalf("reason = %q, want it to mention %q", resp.Reason, reason)
	}
}

func TestFirewallBlockAppliesVerifiesAndRollsBack(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), nil)

	resp := r.do(OpApply, payload, sig)
	expectStatus(t, resp, StatusVerified, "")
	if want := []string{"snapshot", "apply", "verify"}; !reflect.DeepEqual(resp.Steps, want) {
		t.Fatalf("steps = %v", resp.Steps)
	}
	comment := `"athena-00000000-0000-4000-8000-000000000001"`
	want := []string{
		"nft -j list tables",
		"nft add table inet athena_helper",
		"nft add chain inet athena_helper input { type filter hook input priority 0 ; policy accept ; }",
		"nft add rule inet athena_helper input ip saddr 203.0.113.7/32 drop comment " + comment,
		"nft -j -a list chain inet athena_helper input",
	}
	if got := r.run.argv(); !reflect.DeepEqual(got, want) {
		t.Fatalf("argv:\n got %q\nwant %q", got, want)
	}

	expectStatus(t, r.do(OpVerify, payload, sig), StatusVerified, "")
	expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
	if len(r.run.nftRules) != 0 {
		t.Fatalf("rule left behind: %v", r.run.nftRules)
	}
	if last := r.run.argv(); !strings.Contains(strings.Join(last, "\n"), "nft delete rule inet athena_helper input handle 1") {
		t.Fatalf("no delete by handle in %v", last)
	}
	expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
	expectStatus(t, r.do(OpVerify, payload, sig), StatusRolledBack, "")
}

func TestOutboundIPv6UsesDaddr(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionFirewallBlock, map[string]any{"cidr": "2001:db8::/48", "direction": "outbound"}, nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	found := false
	for _, line := range r.run.argv() {
		found = found || strings.HasPrefix(line, "nft add rule inet athena_helper output ip6 daddr 2001:db8::/48 drop comment ")
	}
	if !found {
		t.Fatalf("argv %v", r.run.argv())
	}
}

func TestReplayOfTheSameGrantChangesNothing(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	r.run.calls = nil
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "already handled (applied)")
	assertReadOnly(t, r)
}

func assertReadOnly(t *testing.T, r *rig) {
	t.Helper()
	for _, line := range r.run.argv() {
		if !strings.Contains(line, " list ") && !strings.Contains(line, " show ") {
			t.Fatalf("a repeated delivery changed the host: %v", r.run.argv())
		}
	}
}

func TestARepeatedApplyReportsTheHostEvenAfterTheGrantExpires(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionServiceStop, service("nginx.service", false), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	r.now = r.now.Add(time.Hour)
	r.reopen()
	r.run.calls = nil
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "already handled")
	r.run.units["nginx.service"].ActiveState = "active"
	expectStatus(t, r.do(OpApply, payload, sig), StatusDrifted, "already handled")
	assertReadOnly(t, r)

	expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
	r.run.calls = nil
	expectStatus(t, r.do(OpApply, payload, sig), StatusRolledBack, "already handled (rolled_back)")
	if len(r.run.calls) != 0 {
		t.Fatalf("ran %v", r.run.argv())
	}
}

func TestAnApplyInterruptedByACrashIsReportedNotRefused(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionServiceStop, service("nginx.service", false), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	r.helper.Store.Entry("00000000-0000-4000-8000-000000000001").State = JournalApplying
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "already handled (applying)")
}

func TestFirewallRollbackFailsWhenNftCannotListTheRules(t *testing.T) {
	for _, broken := range []string{"nft -j list tables", "nft -j list table inet", "nft -j -a list chain"} {
		t.Run(broken, func(t *testing.T) {
			r := newRig(t)
			payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), nil)
			expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
			r.run.failOn = broken
			expectStatus(t, r.do(OpRollback, payload, sig), StatusRollbackFailed, "injected failure")
			if len(r.run.nftRules) != 1 {
				t.Fatalf("rules %v", r.run.nftRules)
			}
			r.run.failOn = ""
			expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
			if len(r.run.nftRules) != 0 {
				t.Fatalf("rule left behind: %v", r.run.nftRules)
			}
		})
	}
}

func TestFirewallRollbackAcceptsATableOrChainThatNftSaysIsAbsent(t *testing.T) {
	for name, remove := range map[string]func(*fakeRunner){
		"table": func(f *fakeRunner) { f.tableUp, f.chains, f.nftRules = false, nil, nil },
		"chain": func(f *fakeRunner) { f.chains, f.nftRules = nil, nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), nil)
			expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
			remove(r.run)
			expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
		})
	}
}

func TestFirewallIsNotChangedWhenTheStateBeforeCannotBeRead(t *testing.T) {
	r := newRig(t)
	r.run.failOn = "nft -j list tables"
	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "nothing was changed")
	if len(r.run.nftRules) != 0 || r.run.tableUp {
		t.Fatalf("ran %v", r.run.argv())
	}
}

func replacement() *ContainerInfo {
	return &ContainerInfo{ID: "eeeeeeeeeeee5", Name: "/web", Labels: map[string]string{},
		Networks: map[string]Endpoint{"other": {}}}
}

func TestContainerRollbackLeavesAReplacementWithTheSameNameAlone(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionContainerIsolate, map[string]any{"container": "web"}, nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	r.docker.containers["web"] = replacement()
	r.docker.calls = nil

	expectStatus(t, r.do(OpVerify, payload, sig), StatusDrifted, "not found")
	expectStatus(t, r.do(OpRollback, payload, sig), StatusRollbackFailed, "not found")
	if len(r.docker.calls) != 0 || !reflect.DeepEqual(r.docker.containers["web"].Networks, map[string]Endpoint{"other": {}}) {
		t.Fatalf("touched the replacement: %v", r.docker.calls)
	}
}

func TestContainerRollbackFollowsTheOriginalWhenItsNameMoves(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionContainerIsolate, map[string]any{"container": "web"}, nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	r.docker.containers["web-old"] = r.docker.containers["web"]
	r.docker.containers["web"] = replacement()
	expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
	if n := len(r.docker.containers["web-old"].Networks); n != 2 {
		t.Fatalf("the original rejoined %d networks", n)
	}
	if n := len(r.docker.containers["web"].Networks); n != 1 {
		t.Fatalf("the replacement has %d networks", n)
	}
}

func TestContainerSwappedAfterPreflightIsNotIsolated(t *testing.T) {
	r := newRig(t)
	op, err := r.helper.Verbs[ActionContainerIsolate].Prepare("g", json.RawMessage(`{"container":"web"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := op.Preflight(); err != nil {
		t.Fatal(err)
	}
	r.docker.containers["web"] = replacement()
	if _, err := op.Snapshot(); err == nil {
		t.Fatal("snapshotted the replacement")
	}
	if err := op.Apply(); err == nil || len(r.docker.calls) != 0 {
		t.Fatalf("isolated the replacement: %v %v", err, r.docker.calls)
	}
}

func TestNothingIsAppliedUntilTheJournalDirectoryIsSynced(t *testing.T) {
	for name, failAt := range map[string]int{"nonce": 1, "snapshot": 2} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			syncs := 0
			r.helper.Store.syncDir = func(dir string) error {
				if dir != r.dir {
					t.Fatalf("synced %s, not %s", dir, r.dir)
				}
				if syncs++; syncs == failAt {
					return fmt.Errorf("disk gone")
				}
				return nil
			}
			payload, sig := r.grant(ActionServiceStop, service("nginx.service", false), nil)
			expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "disk gone")
			if syncs != failAt || r.run.units["nginx.service"].ActiveState != "active" {
				t.Fatalf("applied without a durable journal: %d syncs, %v", syncs, r.run.argv())
			}
		})
	}
}

func TestANonceIsSingleUseAcrossGrantsAndRestarts(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), func(b map[string]any) { b["nonce"] = "shared" })
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")

	r.reopen()
	again, againSig := r.grant(ActionFirewallBlock, block("203.0.113.8"), func(b map[string]any) { b["nonce"] = "shared" })
	expectStatus(t, r.do(OpApply, again, againSig), StatusRefused, "nonce was already used")

	r.reopen()
	r.run.calls = nil
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "already")
	assertReadOnly(t, r)
}

func TestAGrantForAnotherNodeIsRefused(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), func(b map[string]any) {
		b["target"] = NodeTargetPrefix + otherNode
	})
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "not this node")
	if len(r.run.calls) != 0 {
		t.Fatalf("ran %v", r.run.argv())
	}
}

func TestExpiryAndLifetimeAreEnforced(t *testing.T) {
	cases := map[string]struct {
		edit   func(map[string]any)
		reason string
	}{
		"expired": {func(b map[string]any) {
			b["expires_at"] = testNow.Add(-time.Second).Format(time.RFC3339Nano)
		}, "expired"},
		"too long": {func(b map[string]any) {
			b["expires_at"] = testNow.Add(time.Hour).Format(time.RFC3339Nano)
		}, "lifetime"},
		"future": {func(b map[string]any) {
			b["issued_at"] = testNow.Add(2 * time.Minute).Format(time.RFC3339Nano)
		}, "future"},
		"inverted": {func(b map[string]any) {
			b["issued_at"] = testNow.Add(-time.Minute).Format(time.RFC3339Nano)
			b["expires_at"] = testNow.Add(-2 * time.Minute).Format(time.RFC3339Nano)
		}, "before it is issued"},
		"no zone": {func(b map[string]any) { b["expires_at"] = "2026-12-21T10:05:00" }, "RFC 3339"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), tc.edit)
			expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, tc.reason)
			if len(r.run.calls) != 0 {
				t.Fatalf("ran %v", r.run.argv())
			}
		})
	}
}

func TestARevokedGrantIsRefusedAndTheRevocationPersists(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), nil)
	var g Grant
	_ = json.Unmarshal([]byte(payload), &g)

	expectStatus(t, r.do(OpApply, payload, sig, g.GrantID), StatusRefused, "revoked")
	r.reopen()
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "revoked")
	if len(r.run.calls) != 0 {
		t.Fatalf("ran %v", r.run.argv())
	}
}

func TestAGrantFromTheWrongKeyIsRefused(t *testing.T) {
	r := newRig(t)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	payload, sig := r.signedBy(stranger, ActionFirewallBlock, block("203.0.113.7"), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "does not verify")
}

func TestTheNodeTaskKeyCannotSignAGrant(t *testing.T) {
	r := newRig(t)
	taskPub, taskPriv, _ := ed25519.GenerateKey(rand.Reader)
	payload, sig := r.signedBy(taskPriv, ActionFirewallBlock, block("203.0.113.7"), func(b map[string]any) {
		b["key_id"] = KeyFingerprint(taskPub)
	})
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "does not verify")

	if err := CheckDistinctKeys(taskPub, taskPub); err != ErrSameKey {
		t.Fatalf("a helper pinned to the node-task key must refuse to start, got %v", err)
	}
	if err := CheckDistinctKeys(r.pub, taskPub); err != nil {
		t.Fatalf("distinct keys refused: %v", err)
	}
}

func TestAGrantNamingAnotherKeyIdIsRefused(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), func(b map[string]any) { b["key_id"] = "0000000000000000" })
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "does not trust")
}

func TestATamperedPayloadIsRefused(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), nil)
	tampered := strings.Replace(payload, "203.0.113.7", "203.0.113.8", 1)
	expectStatus(t, r.do(OpApply, tampered, sig), StatusRefused, "does not verify")
}

func TestFirewallRefusesAthenasManagementPath(t *testing.T) {
	for _, address := range []string{coreIP, "198.51.100.0/24", "198.0.0.0/8", "10.0.0.0/7", "127.0.0.1", "0.0.0.0/0", "::/0", "::1"} {
		t.Run(address, func(t *testing.T) {
			r := newRig(t)
			payload, sig := r.grant(ActionFirewallBlock, block(address), nil)
			expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "")
			for _, line := range r.run.argv() {
				if strings.Contains(line, "add") {
					t.Fatalf("changed the firewall: %v", r.run.argv())
				}
			}
		})
	}
}

func TestFirewallFailsClosedWhenTheManagementHostCannotBeResolved(t *testing.T) {
	r := newRig(t)
	r.helper.Verbs[ActionFirewallBlock].(*Firewall).Resolve = func(string) ([]net.IP, error) {
		return nil, fmt.Errorf("dns down")
	}
	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "cannot resolve")
}

func TestBadParametersAreRefused(t *testing.T) {
	cases := map[string]struct {
		action string
		params map[string]any
	}{
		"extra key":        {ActionFirewallBlock, map[string]any{"cidr": "203.0.113.7", "direction": "inbound", "port": 22}},
		"bad direction":    {ActionFirewallBlock, map[string]any{"cidr": "203.0.113.7", "direction": "sideways"}},
		"hostname":         {ActionFirewallBlock, map[string]any{"cidr": "evil.example", "direction": "inbound"}},
		"indicator keys":   {ActionIndicatorBlock, map[string]any{"cidr": "203.0.113.7", "direction": "inbound"}},
		"unit injection":   {ActionServiceStop, map[string]any{"unit": "--now nginx.service", "disable": false}},
		"unit not service": {ActionServiceStop, map[string]any{"unit": "nginx.socket", "disable": false}},
		"container option": {ActionContainerIsolate, map[string]any{"container": "-f"}},
		"package option":   {ActionPackagePin, map[string]any{"package": "-o", "version": "1", "reinstall_previous": true}},
		"version space":    {ActionPackagePin, map[string]any{"package": "openssl", "version": "1 2", "reinstall_previous": true}},
		"missing key":      {ActionPackagePin, map[string]any{"package": "openssl", "version": "1"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			payload, sig := r.grant(tc.action, tc.params, nil)
			expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "")
			if len(r.run.calls) != 0 || len(r.docker.calls) != 0 {
				t.Fatalf("ran %v %v", r.run.argv(), r.docker.calls)
			}
		})
	}
}

func TestAnUnknownOrDisabledActionIsRefused(t *testing.T) {
	r := newRig(t)
	delete(r.helper.Verbs, ActionPackagePin)
	payload, sig := r.grant(ActionPackagePin, map[string]any{"package": "openssl", "version": "1", "reinstall_previous": true}, nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "not enabled")
	payload, sig = r.grant("host.run_anything", map[string]any{}, nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "not enabled")
}

func service(unit string, disable bool) map[string]any {
	return map[string]any{"unit": unit, "disable": disable}
}

func TestServiceStopAndDisableWithItsInverse(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionServiceStop, service("nginx.service", true), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	show := "systemctl show --property=Id,Names,LoadState,ActiveState,UnitFileState -- nginx.service"
	want := []string{show, show, show, "systemctl stop -- nginx.service", "systemctl disable -- nginx.service", show}
	if got := r.run.argv(); !reflect.DeepEqual(got, want) {
		t.Fatalf("argv:\n got %q\nwant %q", got, want)
	}
	r.run.calls = nil
	expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
	want = []string{"systemctl enable -- nginx.service", "systemctl start -- nginx.service", show}
	if got := r.run.argv(); !reflect.DeepEqual(got, want) {
		t.Fatalf("rollback argv:\n got %q\nwant %q", got, want)
	}
	if st := r.run.units["nginx.service"]; st.ActiveState != "active" || st.UnitFileState != "enabled" {
		t.Fatalf("not restored: %+v", st)
	}
}

func TestProtectedUnitsAreRefused(t *testing.T) {
	r := newRig(t)
	r.helper.Verbs[ActionServiceStop].(*Services).Extra = []string{"postgresql.service"}
	for _, unit := range []string{
		"sshd.service", "ssh.service", "athena-node.service", "athena-helper.service",
		"docker.service", "containerd.service", "systemd-journald.service", "sshd@1-10.0.0.1:22.service",
		"Athena-Node.service", "postgresql.service", "dbus.service",
	} {
		payload, sig := r.grant(ActionServiceStop, service(unit, false), nil)
		expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "protected")
	}
	if len(r.run.calls) != 0 {
		t.Fatalf("touched a protected unit: %v", r.run.argv())
	}
}

func changedUnits(r *rig) []string {
	var changed []string
	for _, line := range r.run.argv() {
		if !strings.HasPrefix(line, "systemctl show ") {
			changed = append(changed, line)
		}
	}
	return changed
}

func TestAnAliasOfAProtectedUnitIsRefused(t *testing.T) {
	r := newRig(t)
	r.helper.Verbs[ActionServiceStop].(*Services).Extra = []string{"postgresql.service"}
	r.run.aliases = map[string]string{}
	for alias, unit := range map[string]string{
		"remote-login.service": "sshd.service",
		"fleet.service":        "athena-node.service",
		"db.service":           "postgresql.service",
	} {
		r.run.units[unit] = &unitState{LoadState: "loaded", ActiveState: "active", UnitFileState: "enabled"}
		r.run.aliases[alias] = unit
		payload, sig := r.grant(ActionServiceStop, service(alias, true), nil)
		expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, unit+", which is on the protected list")
	}
	if changed := changedUnits(r); len(changed) != 0 {
		t.Fatalf("changed a protected unit: %q", changed)
	}
}

func TestAnAliasThatMovesToAProtectedUnitIsNotFollowed(t *testing.T) {
	r := newRig(t)
	r.run.units["sshd.service"] = &unitState{LoadState: "loaded", ActiveState: "active", UnitFileState: "enabled"}
	r.run.aliases = map[string]string{"web.service": "nginx.service"}
	r.run.onShow = func() { r.run.aliases["web.service"] = "sshd.service" }
	payload, sig := r.grant(ActionServiceStop, service("web.service", false), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusRolledBack, "protected list")
	if st := r.run.units["sshd.service"]; st.ActiveState != "active" {
		t.Fatal("stopped the protected unit")
	}
	for _, line := range changedUnits(r) {
		if strings.Contains(line, " stop ") {
			t.Fatalf("stopped a unit after its alias moved: %q", line)
		}
	}
}

func TestAnAllowedAliasIsStoppedAndRestoredByItsCanonicalName(t *testing.T) {
	r := newRig(t)
	r.run.aliases = map[string]string{"web.service": "nginx.service"}
	payload, sig := r.grant(ActionServiceStop, service("web.service", true), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	delete(r.run.aliases, "web.service")
	expectStatus(t, r.do(OpVerify, payload, sig), StatusVerified, "")
	expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
	want := []string{
		"systemctl stop -- nginx.service", "systemctl disable -- nginx.service",
		"systemctl enable -- nginx.service", "systemctl start -- nginx.service",
	}
	if got := changedUnits(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("argv:\n got %q\nwant %q", got, want)
	}
}

func TestAnUnloadedUnitIsRefusedWithoutChange(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionServiceStop, service("ghost.service", false), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "not a loaded unit")
	for _, line := range r.run.argv() {
		if strings.Contains(line, "stop") {
			t.Fatalf("stopped: %v", r.run.argv())
		}
	}
}

func TestAFailedVerifyRollsBackWithTheInverse(t *testing.T) {
	r := newRig(t)
	r.run.failOn = "nft -j -a list chain"
	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), nil)
	resp := r.do(OpApply, payload, sig)
	expectStatus(t, resp, StatusRollbackFailed, "verify failed")

	r2 := newRig(t)
	r2.run.keepRule = false
	r2.run.units["nginx.service"].ActiveState = "active"
	payload, sig = r2.grant(ActionServiceStop, service("nginx.service", false), nil)
	r2.run.failOn = "systemctl stop"
	resp = r2.do(OpApply, payload, sig)
	expectStatus(t, resp, StatusRolledBack, "apply failed")
	if want := []string{"snapshot", "apply", "rollback"}; !reflect.DeepEqual(resp.Steps, want) {
		t.Fatalf("steps = %v", resp.Steps)
	}
	if r2.run.units["nginx.service"].ActiveState != "active" {
		t.Fatal("unit was not restored")
	}
	expectStatus(t, r2.do(OpVerify, payload, sig), StatusRolledBack, "")
}

func TestARollbackBeforeApplyCancelsTheGrant(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), nil)
	expectStatus(t, r.do(OpRollback, payload, sig), StatusNothingApplied, "")
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "already")
	expectStatus(t, r.do(OpVerify, payload, sig), StatusRolledBack, "")
	if len(r.run.calls) != 0 {
		t.Fatalf("ran %v", r.run.argv())
	}
}

func TestRollbackStillWorksAfterTheGrantExpires(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionServiceStop, service("nginx.service", false), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	r.now = r.now.Add(time.Hour)
	r.reopen()
	expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
	if r.run.units["nginx.service"].ActiveState != "active" {
		t.Fatal("unit was not restarted")
	}
}

func TestContainerIsolateDetachesAndReattaches(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionContainerIsolate, map[string]any{"container": "web"}, nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	want := []string{"disconnect backend aaaaaaaaaaaa1", "disconnect frontend aaaaaaaaaaaa1"}
	if !reflect.DeepEqual(r.docker.calls, want) {
		t.Fatalf("docker calls %v", r.docker.calls)
	}
	if n := len(r.docker.containers["web"].Networks); n != 0 {
		t.Fatalf("still attached to %d networks", n)
	}
	expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
	if got := r.docker.calls[2:]; !reflect.DeepEqual(got, []string{
		"connect backend aaaaaaaaaaaa1 ", "connect frontend aaaaaaaaaaaa1 web",
	}) {
		t.Fatalf("reattach calls %v", got)
	}
}

func TestAthenasOwnContainersAreNeverIsolated(t *testing.T) {
	r := newRig(t)
	r.helper.Verbs[ActionContainerIsolate].(*Containers).Extra = []string{"web"}
	for _, name := range []string{"athena-api-1", "sidecar", "web"} {
		payload, sig := r.grant(ActionContainerIsolate, map[string]any{"container": name}, nil)
		expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "part of Athena")
	}
	payload, sig := r.grant(ActionContainerIsolate, map[string]any{"container": "hostnet"}, nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "host network")
	payload, sig = r.grant(ActionContainerIsolate, map[string]any{"container": "missing"}, nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "not found")
	if len(r.docker.calls) != 0 {
		t.Fatalf("docker calls %v", r.docker.calls)
	}
}

func pin(reinstall bool) map[string]any {
	return map[string]any{"package": "openssl", "version": "3.0.2-0ubuntu1.10", "reinstall_previous": reinstall}
}

func TestPackagePinWithAptUsesFixedArgvAndHolds(t *testing.T) {
	r := newRig(t)
	r.run.installed = map[string]bool{"dpkg-query": true, "apt-get": true, "apt-mark": true}
	r.run.pkgVer = "3.0.2-0ubuntu1.15"
	payload, sig := r.grant(ActionPackagePin, pin(true), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	query := "dpkg-query -W -f=${Version} -- openssl"
	want := []string{
		query, "apt-mark showhold",
		"apt-get install -y --allow-downgrades --no-install-recommends openssl=3.0.2-0ubuntu1.10",
		"apt-mark hold openssl",
		query, "apt-mark showhold",
	}
	if got := r.run.argv(); !reflect.DeepEqual(got, want) {
		t.Fatalf("argv:\n got %q\nwant %q", got, want)
	}
	r.run.calls = nil
	expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
	want = []string{
		"apt-mark unhold openssl",
		"apt-get install -y --allow-downgrades --no-install-recommends openssl=3.0.2-0ubuntu1.15",
		query, "apt-mark showhold",
	}
	if got := r.run.argv(); !reflect.DeepEqual(got, want) {
		t.Fatalf("rollback argv:\n got %q\nwant %q", got, want)
	}
	if r.run.pkgVer != "3.0.2-0ubuntu1.15" || r.run.pkgHeld {
		t.Fatalf("not restored: %s held=%v", r.run.pkgVer, r.run.pkgHeld)
	}
}

func TestPackagePinRollbackKeepsAMaliciousPreviousVersionOut(t *testing.T) {
	r := newRig(t)
	r.run.installed = map[string]bool{"rpm": true, "dnf": true}
	r.run.pkgVer = "3.0.7-27.el9"
	params := map[string]any{"package": "openssl", "version": "3.0.7-25.el9", "reinstall_previous": false}
	payload, sig := r.grant(ActionPackagePin, params, nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	query := "rpm -q --qf %{VERSION}-%{RELEASE} -- openssl"
	want := []string{query, "dnf -y install openssl-3.0.7-25.el9", query}
	if got := r.run.argv(); !reflect.DeepEqual(got, want) {
		t.Fatalf("argv:\n got %q\nwant %q", got, want)
	}
	r.run.calls = nil
	expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
	if len(r.run.calls) != 0 || r.run.pkgVer != "3.0.7-25.el9" {
		t.Fatalf("reinstalled the previous version: %v", r.run.argv())
	}
}

func TestNoPackageManagerIsARefusal(t *testing.T) {
	r := newRig(t)
	r.run.installed = map[string]bool{}
	payload, sig := r.grant(ActionPackagePin, pin(true), nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "no supported package manager")
}

func TestTheSystemRunnerOnlyRunsAllowlistedBinaries(t *testing.T) {
	for _, name := range []string{"sh", "bash", "/bin/sh", "curl", "python3", ""} {
		if _, err := (SystemRunner{}).Run(name, "-c", "id"); err == nil || !strings.Contains(err.Error(), "not a binary the helper may run") {
			t.Fatalf("%q: %v", name, err)
		}
	}
	for name, paths := range binaries {
		for _, path := range paths {
			if !filepath.IsAbs(path) {
				t.Fatalf("%s resolves to a relative path %s", name, path)
			}
		}
	}
}

func TestTheSocketServesOneRequestPerConnection(t *testing.T) {
	r := newRig(t)
	dir, err := os.MkdirTemp("", "ah")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	listener, err := Listen(filepath.Join(dir, "h.sock"), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() { _ = r.helper.Serve(listener) }()

	info, err := os.Stat(filepath.Join(dir, "h.sock"))
	if err != nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode %v %v", info.Mode(), err)
	}

	payload, sig := r.grant(ActionFirewallBlock, block("203.0.113.7"), nil)
	conn, err := net.Dial("unix", filepath.Join(dir, "h.sock"))
	if err != nil {
		t.Fatal(err)
	}
	_ = json.NewEncoder(conn).Encode(Request{Op: OpApply, GrantPayload: payload, GrantSignature: sig})
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	expectStatus(t, resp, StatusVerified, "")

	conn, _ = net.Dial("unix", filepath.Join(dir, "h.sock"))
	_, _ = conn.Write([]byte(`{"op":"apply","command":"id"}`))
	resp = Response{}
	_ = json.NewDecoder(conn).Decode(&resp)
	conn.Close()
	expectStatus(t, resp, StatusRefused, "malformed")
}

func TestConfigRejectsUnknownActionsAndFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "helper.json")
	_ = os.WriteFile(path, []byte(`{"actions":["host.shell"]}`), 0o600)
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("accepted an unknown action")
	}
	_ = os.WriteFile(path, []byte(`{"exec":"/bin/sh"}`), 0o600)
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("accepted an unknown field")
	}
	_ = os.WriteFile(path, []byte(`{"actions":["host.firewall_block"],"protected_hosts":["10.0.0.5"]}`), 0o600)
	cfg, err := LoadConfig(path)
	if err != nil || !reflect.DeepEqual(cfg.Actions, []string{ActionFirewallBlock}) {
		t.Fatalf("%v %v", cfg, err)
	}
}

func TestGrantKeyLoadsRawOrBase64(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	raw := filepath.Join(dir, "raw")
	b64 := filepath.Join(dir, "b64")
	_ = os.WriteFile(raw, pub, 0o644)
	_ = os.WriteFile(b64, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644)
	for _, path := range []string{raw, b64} {
		got, err := LoadGrantKey(path)
		if err != nil || !got.Equal(pub) {
			t.Fatalf("%s: %v", path, err)
		}
	}
	host, err := ManagementHost("https://core.example.test:8443/")
	if err != nil || host != "core.example.test" {
		t.Fatalf("%s %v", host, err)
	}
}

func TestAnIndicatorBlockGrantBlocksBothDirectionsAndUnblocks(t *testing.T) {
	r := newRig(t)
	payload, sig := r.grant(ActionIndicatorBlock, map[string]any{"indicator": "203.0.113.0/24", "direction": "both"}, nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusVerified, "")
	comment := `"athena-00000000-0000-4000-8000-000000000001"`
	var rules []string
	for _, line := range r.run.argv() {
		if strings.HasPrefix(line, "nft add rule") {
			rules = append(rules, line)
		}
	}
	want := []string{
		"nft add rule inet athena_helper input ip saddr 203.0.113.0/24 drop comment " + comment,
		"nft add rule inet athena_helper output ip daddr 203.0.113.0/24 drop comment " + comment,
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("rules:\n got %q\nwant %q", rules, want)
	}
	expectStatus(t, r.do(OpRollback, payload, sig), StatusRolledBack, "")
	if len(r.run.nftRules) != 0 {
		t.Fatalf("rules left behind: %v", r.run.nftRules)
	}
	payload, sig = r.grant(ActionIndicatorBlock, map[string]any{"indicator": coreIP, "direction": "outbound"}, nil)
	expectStatus(t, r.do(OpApply, payload, sig), StatusRefused, "management path")
}
