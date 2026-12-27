package collect

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
)

const (
	MaxAuthEvents       = 2000
	MaxAuthMessageBytes = 512
	maxJournalLineBytes = 1 << 20
)

var journalReaderGroups = []string{"systemd-journal", "adm", "wheel"}

type AuthEvent struct {
	Cursor     string `json:"cursor"`
	Timestamp  string `json:"timestamp_us"`
	Identifier string `json:"identifier,omitempty"`
	PID        int    `json:"pid,omitempty"`
	Message    string `json:"message"`
}

type AuthReport struct {
	Source    string      `json:"source"`
	Events    []AuthEvent `json:"events"`
	Malformed int         `json:"malformed"`
	Truncated bool        `json:"truncated"`
}

func AuthEvents(args map[string]any) (AuthReport, error) {
	if isDarwin() {
		return darwinAuthEvents(args)
	}
	if err := canReadSystemJournal(); err != nil {
		return AuthReport{}, err
	}
	out, err := run("journalctl", "--no-pager", "--quiet", "--output=json",
		"--lines="+strconv.Itoa(MaxAuthEvents), "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10")
	if err != nil {
		return AuthReport{}, fmt.Errorf("journalctl unavailable: %w", err)
	}
	return parseJournal(out), nil
}

func canReadSystemJournal() error {
	if os.Geteuid() == 0 {
		return nil
	}
	gids, err := os.Getgroups()
	if err != nil {
		return fmt.Errorf("cannot read this process's groups: %w", err)
	}
	member := map[string]bool{}
	for _, gid := range gids {
		member[strconv.Itoa(gid)] = true
	}
	for _, name := range journalReaderGroups {
		if g, err := user.LookupGroup(name); err == nil && member[g.Gid] {
			return nil
		}
	}
	return fmt.Errorf("the agent is not in a group that can read the system journal (%s); "+
		"authentication events would be incomplete", strings.Join(journalReaderGroups, ", "))
}

func parseJournal(out string) AuthReport {
	report := AuthReport{Source: "journald", Events: []AuthEvent{}}
	s := bufio.NewScanner(strings.NewReader(out))
	s.Buffer(make([]byte, 0, 64<<10), maxJournalLineBytes)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		event, ok := journalEvent(line)
		if !ok {
			report.Malformed++
			continue
		}
		if len(report.Events) >= MaxAuthEvents {
			report.Truncated = true
			break
		}
		report.Events = append(report.Events, event)
	}
	if s.Err() != nil {
		report.Truncated = true
	}
	return report
}

func journalEvent(line string) (AuthEvent, bool) {
	var raw map[string]json.RawMessage
	if json.Unmarshal([]byte(line), &raw) != nil {
		return AuthEvent{}, false
	}
	cursor := journalString(raw["__CURSOR"])
	ts := journalString(raw["__REALTIME_TIMESTAMP"])
	if cursor == "" || ts == "" {
		return AuthEvent{}, false
	}
	if _, err := strconv.ParseInt(ts, 10, 64); err != nil {
		return AuthEvent{}, false
	}
	event := AuthEvent{
		Cursor:     truncateUTF8(cursor, 256),
		Timestamp:  ts,
		Identifier: truncateUTF8(journalString(raw["SYSLOG_IDENTIFIER"]), 64),
		Message:    truncateUTF8(journalString(raw["MESSAGE"]), MaxAuthMessageBytes),
	}
	if pid, err := strconv.Atoi(journalString(raw["_PID"])); err == nil {
		event.PID = pid
	}
	return event, true
}

func journalString(raw json.RawMessage) string {
	var s string
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return strings.ToValidUTF8(s, "?")
}
