package collect

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	evidenceQueryTimeout   = 30 * time.Second
	maxEvidenceOutputBytes = 4 << 20
	MaxEvidenceRows        = 500
	maxEvidenceCellBytes   = 1024
	maxEvidenceKeyBytes    = 64
)

var evidenceQueries = map[string]string{
	"process_loaded_libraries":     "SELECT DISTINCT p.pid AS pid, p.name AS name, m.path AS path FROM process_memory_map AS m JOIN processes AS p USING (pid) WHERE m.path LIKE '%.so%';",
	"listening_sockets_by_process": "SELECT DISTINCT p.pid AS pid, p.name AS name, p.path AS path, l.address AS address, l.port AS port, l.protocol AS protocol FROM listening_ports AS l JOIN processes AS p USING (pid) WHERE l.port > 0;",
	"running_process_binaries":     "SELECT pid, name, path, uid, start_time, on_disk FROM processes;",
	"recent_system_binary_changes": "SELECT path, size, mode, uid, mtime FROM file WHERE (path LIKE '/usr/bin/%' OR path LIKE '/usr/sbin/%' OR path LIKE '/usr/local/bin/%' OR path LIKE '/usr/lib/%') AND mtime > (strftime('%s', 'now') - 1209600);",
	"cron_entries":                 "SELECT path, minute, hour, day_of_month, month, day_of_week, command FROM crontab;",
	"non_vendor_systemd_units":     "SELECT id, description, load_state, active_state, sub_state, fragment_path FROM systemd_units WHERE fragment_path != '' AND fragment_path NOT LIKE '/usr/lib/systemd/%' AND fragment_path NOT LIKE '/lib/systemd/%';",
	"loaded_kernel_modules":        "SELECT name, size, used_by, status FROM kernel_modules;",
	"ssh_authorized_keys":          "SELECT u.username AS username, k.key_file AS key_file, k.algorithm AS algorithm FROM users AS u JOIN authorized_keys AS k USING (uid);",
	"setuid_binaries":              "SELECT path, username, groupname, permissions FROM suid_bin;",
}

var evidenceQueryID = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

var osqueryAvailable = func() bool {
	_, err := exec.LookPath("osqueryi")
	return err == nil
}

var runOsquery = func(sql string) (string, bool, error) {
	return runLimited(evidenceQueryTimeout, maxEvidenceOutputBytes, "osqueryi", "--json", sql)
}

type EvidenceResult struct {
	Status    string              `json:"status"`
	QueryID   string              `json:"query_id"`
	Rows      []map[string]string `json:"rows"`
	Truncated bool                `json:"truncated,omitempty"`
	Reason    string              `json:"reason,omitempty"`
}

func EvidenceQueryIDs() []string {
	ids := make([]string, 0, len(evidenceQueries))
	for id := range evidenceQueries {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func evidenceQueryArg(args map[string]any) (string, error) {
	if len(args) != 1 {
		return "", fmt.Errorf("run_evidence_query takes exactly one argument, query_id")
	}
	raw, ok := args["query_id"]
	if !ok {
		return "", fmt.Errorf("run_evidence_query takes exactly one argument, query_id")
	}
	id, ok := raw.(string)
	if !ok || !evidenceQueryID.MatchString(id) {
		return "", fmt.Errorf("query_id must be an allowlisted query id, never a query")
	}
	if _, known := evidenceQueries[id]; !known {
		return "", fmt.Errorf("unknown evidence query id %q", id)
	}
	return id, nil
}

func EvidenceQuery(args map[string]any) (EvidenceResult, error) {
	id, err := evidenceQueryArg(args)
	if err != nil {
		return EvidenceResult{}, err
	}
	if !osqueryAvailable() {
		return EvidenceResult{Status: "unavailable", QueryID: id, Reason: "osquery is not installed on this host"}, nil
	}
	out, truncated, err := runOsquery(evidenceQueries[id])
	if err != nil {
		return EvidenceResult{Status: "unavailable", QueryID: id, Reason: truncateUTF8("osqueryi failed: "+err.Error(), 300)}, nil
	}
	if truncated {
		return EvidenceResult{Status: "unavailable", QueryID: id, Reason: "osquery output exceeded the size cap"}, nil
	}
	rows, shortened, err := parseOsqueryRows(out)
	if err != nil {
		return EvidenceResult{Status: "unavailable", QueryID: id, Reason: "osquery output was not readable"}, nil
	}
	result := EvidenceResult{Status: "ok", QueryID: id, Rows: rows, Truncated: shortened}
	if len(rows) > MaxEvidenceRows {
		result.Rows = rows[:MaxEvidenceRows]
		result.Truncated = true
	}
	return result, nil
}

func parseOsqueryRows(out string) (rows []map[string]string, shortened bool, err error) {
	var raw []map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &raw); err != nil {
		return nil, false, err
	}
	if raw == nil {
		return nil, false, fmt.Errorf("osquery returned null, not a list of rows")
	}
	rows = make([]map[string]string, 0, len(raw))
	for _, r := range raw {
		row := make(map[string]string, len(r))
		for k, v := range r {
			s, ok := v.(string)
			if !ok {
				b, _ := json.Marshal(v)
				s = string(b)
			}
			key, cell := truncateUTF8(k, maxEvidenceKeyBytes), truncateUTF8(s, maxEvidenceCellBytes)
			shortened = shortened || len(key) < len(k) || len(cell) < len(s)
			row[key] = cell
		}
		rows = append(rows, row)
	}
	return rows, shortened, nil
}
