package collect

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type fakeOsquery struct {
	calls     []string
	out       string
	truncated bool
	err       error
}

func withFakeOsquery(t *testing.T, installed bool, fake *fakeOsquery) {
	t.Helper()
	prevAvailable, prevRun := osqueryAvailable, runOsquery
	osqueryAvailable = func() bool { return installed }
	runOsquery = func(sql string) (string, bool, error) {
		fake.calls = append(fake.calls, sql)
		return fake.out, fake.truncated, fake.err
	}
	t.Cleanup(func() { osqueryAvailable, runOsquery = prevAvailable, prevRun })
}

func TestEvidenceQueryRunsTheFixedSQLForAnAllowlistedID(t *testing.T) {
	fake := &fakeOsquery{out: `[{"pid":"811","name":"sshd","port":"22","address":"0.0.0.0","protocol":"6","path":"/usr/sbin/sshd"}]`}
	withFakeOsquery(t, true, fake)

	result, err := EvidenceQuery(map[string]any{"query_id": "listening_sockets_by_process"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.calls) != 1 || fake.calls[0] != evidenceQueries["listening_sockets_by_process"] {
		t.Fatalf("must run exactly the node's own SQL, ran %q", fake.calls)
	}
	if result.Status != "ok" || result.QueryID != "listening_sockets_by_process" || len(result.Rows) != 1 {
		t.Fatalf("unexpected result %+v", result)
	}
	if result.Rows[0]["name"] != "sshd" || result.Rows[0]["port"] != "22" {
		t.Fatalf("row not kept: %+v", result.Rows[0])
	}
}

func TestEvidenceQueryRefusesUnknownIDsWithoutRunningAnything(t *testing.T) {
	fake := &fakeOsquery{out: "[]"}
	withFakeOsquery(t, true, fake)

	for _, id := range []string{"shell_history", "processes", "not_a_query"} {
		if _, err := EvidenceQuery(map[string]any{"query_id": id}); err == nil {
			t.Fatalf("unknown id %q must be refused", id)
		}
	}
	if len(fake.calls) != 0 {
		t.Fatalf("nothing may run for a refused id, ran %q", fake.calls)
	}
}

func TestEvidenceQueryRefusesAnythingShapedLikeSQLOrExtraArguments(t *testing.T) {
	fake := &fakeOsquery{out: "[]"}
	withFakeOsquery(t, true, fake)

	refused := []map[string]any{
		{"query_id": "SELECT * FROM shell_history;"},
		{"query_id": "cron_entries; SELECT * FROM users"},
		{"query_id": "cron_entries' OR '1'='1"},
		{"query_id": "Cron_Entries"},
		{"query_id": strings.Repeat("a", 65)},
		{"query_id": 7},
		{"query_id": []any{"cron_entries"}},
		{"query_id": "cron_entries", "sql": "SELECT 1"},
		{"sql": "SELECT * FROM processes"},
		{},
		nil,
	}
	for _, args := range refused {
		if _, err := EvidenceQuery(args); err == nil {
			t.Fatalf("arguments %v must be refused", args)
		}
	}
	if len(fake.calls) != 0 {
		t.Fatalf("nothing may run for refused arguments, ran %q", fake.calls)
	}
}

func TestEvidenceQueryReportsUnavailableWithoutOsquery(t *testing.T) {
	fake := &fakeOsquery{}
	withFakeOsquery(t, false, fake)

	result, err := EvidenceQuery(map[string]any{"query_id": "cron_entries"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "unavailable" || result.Rows != nil || len(fake.calls) != 0 {
		t.Fatalf("missing osquery must be unavailable, never an empty result: %+v", result)
	}
}

func TestEvidenceQueryNeverReportsAFailedOrOversizedRunAsEmpty(t *testing.T) {
	cases := []*fakeOsquery{
		{err: errors.New("exit status 1")},
		{out: `[{"name":"x"`, truncated: true},
		{out: "not json"},
		{out: "null"},
	}
	for _, fake := range cases {
		withFakeOsquery(t, true, fake)
		result, err := EvidenceQuery(map[string]any{"query_id": "loaded_kernel_modules"})
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != "unavailable" || result.Reason == "" || result.Rows != nil {
			t.Fatalf("a failed run must be unavailable with a reason: %+v", result)
		}
	}
}

func TestEvidenceQueryCapsRowsAndMarksTheResultTruncated(t *testing.T) {
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < MaxEvidenceRows+5; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"name":"m"}`)
	}
	b.WriteString("]")
	withFakeOsquery(t, true, &fakeOsquery{out: b.String()})

	result, err := EvidenceQuery(map[string]any{"query_id": "loaded_kernel_modules"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Rows) != MaxEvidenceRows || !result.Truncated {
		t.Fatalf("rows must be capped and flagged: %d rows, truncated=%v", len(result.Rows), result.Truncated)
	}
}

func TestEvidenceQueryMarksAShortenedCellOrKeyAsTruncatedBelowTheRowCap(t *testing.T) {
	cases := map[string]struct {
		row       map[string]any
		truncated bool
	}{
		"cell over the cap":     {map[string]any{"path": strings.Repeat("x", maxEvidenceCellBytes+1)}, true},
		"cell at the cap":       {map[string]any{"path": strings.Repeat("x", maxEvidenceCellBytes)}, false},
		"non-string over cap":   {map[string]any{"path": []string{strings.Repeat("x", maxEvidenceCellBytes)}}, true},
		"key over the cap":      {map[string]any{strings.Repeat("k", maxEvidenceKeyBytes+1): "x"}, true},
		"multi-byte at the cut": {map[string]any{"path": strings.Repeat("x", maxEvidenceCellBytes-1) + "é"}, true},
	}
	for name, tc := range cases {
		out, err := json.Marshal([]map[string]any{{"path": "/bin/true"}, tc.row, {"path": "/bin/false"}})
		if err != nil {
			t.Fatal(err)
		}
		withFakeOsquery(t, true, &fakeOsquery{out: string(out)})
		result, err := EvidenceQuery(map[string]any{"query_id": "running_process_binaries"})
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != "ok" || len(result.Rows) != 3 || result.Truncated != tc.truncated {
			t.Fatalf("%s: status=%s rows=%d truncated=%v", name, result.Status, len(result.Rows), result.Truncated)
		}
	}
}

func TestEvidenceQueryWithNoMatchesSendsAnEmptyRowListToCore(t *testing.T) {
	withFakeOsquery(t, true, &fakeOsquery{out: "[]"})
	result, err := EvidenceQuery(map[string]any{"query_id": "loaded_kernel_modules"})
	if err != nil {
		t.Fatal(err)
	}
	sent, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	// core/tests/test_evidence_requests.py feeds the same file to core.
	want, err := os.ReadFile("../../../core/tests/fixtures/evidence_zero_rows.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(sent) != strings.TrimSpace(string(want)) {
		t.Fatalf("sent %s, core expects %s", sent, want)
	}
}

func TestEvidenceQueriesNeverReadShellHistory(t *testing.T) {
	for id, sql := range evidenceQueries {
		lowered := strings.ToLower(sql)
		if strings.Contains(lowered, "shell_history") || strings.Contains(lowered, "cmdline") {
			t.Fatalf("%s reads shell history or command lines", id)
		}
		if !strings.HasPrefix(lowered, "select ") || strings.Count(sql, ";") != 1 || !strings.HasSuffix(sql, ";") {
			t.Fatalf("%s must be one read-only SELECT", id)
		}
	}
}

func TestCappedBufferStopsAtItsLimit(t *testing.T) {
	c := &cappedBuffer{limit: 4}
	_, _ = c.Write([]byte("abc"))
	_, _ = c.Write([]byte("defg"))
	if c.buf.String() != "abcd" || !c.truncated {
		t.Fatalf("got %q truncated=%v", c.buf.String(), c.truncated)
	}
}

func TestEvidenceCapabilityIsRegistered(t *testing.T) {
	if _, ok := Registry["run_evidence_query"]; !ok {
		t.Fatal("run_evidence_query must be a registered capability")
	}
}
