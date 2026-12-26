package helper

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var unitPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,240}\.service$`)

var ProtectedUnits = []string{
	"athena-node.service",
	"athena-helper.service",
	"sshd.service",
	"ssh.service",
	"docker.service",
	"containerd.service",
	"dbus.service",
	"dbus-broker.service",
	"polkit.service",
	"NetworkManager.service",
	"networking.service",
	"auditd.service",
}

var protectedUnitPrefixes = []string{"systemd-", "sshd@", "ssh@", "getty@", "serial-getty@", "athena-"}

type Services struct {
	Run   Runner
	Extra []string
}

type serviceParams struct {
	Unit    string `json:"unit"`
	Disable bool   `json:"disable"`
}

type serviceOp struct {
	s *Services
	p serviceParams
	// The canonical name systemd resolved the requested one to.
	id string
}

type unitState struct {
	ID            string `json:"id,omitempty"`
	LoadState     string `json:"load_state"`
	ActiveState   string `json:"active_state"`
	UnitFileState string `json:"unit_file_state"`
	names         []string
}

func (s *Services) Prepare(_ string, raw json.RawMessage) (Operation, error) {
	var p serviceParams
	if err := decodeParams(raw, &p, "unit", "disable"); err != nil {
		return nil, err
	}
	if !unitPattern.MatchString(p.Unit) {
		return nil, refuse("unit must be a plain systemd .service name")
	}
	return &serviceOp{s: s, p: p}, nil
}

func (s *Services) protected(unit string) bool {
	for _, name := range append(append([]string(nil), ProtectedUnits...), s.Extra...) {
		if strings.EqualFold(unit, name) {
			return true
		}
	}
	for _, prefix := range protectedUnitPrefixes {
		if strings.HasPrefix(strings.ToLower(unit), strings.ToLower(prefix)) {
			return true
		}
	}
	return false
}

func (o *serviceOp) Preflight() error {
	if o.s.protected(o.p.Unit) {
		return refuse("%s is on the protected list and cannot be stopped", o.p.Unit)
	}
	id, err := o.identify()
	if err != nil {
		return err
	}
	o.id = id
	return nil
}

// systemctl follows aliases, so an allowed name can stand for a protected unit.
// Every name systemd knows the unit by has to be allowed.
func (o *serviceOp) identify() (string, error) {
	st, err := o.state(o.p.Unit)
	if err != nil {
		return "", fmt.Errorf("cannot resolve %s: %w", o.p.Unit, err)
	}
	if !unitPattern.MatchString(st.ID) || len(st.names) == 0 {
		return "", refuse("systemd did not say which unit %s is", o.p.Unit)
	}
	for _, name := range append([]string{st.ID}, st.names...) {
		if o.s.protected(name) {
			return "", refuse("%s is %s, which is on the protected list and cannot be stopped", o.p.Unit, name)
		}
	}
	return st.ID, nil
}

func (o *serviceOp) unit(before unitState) string {
	if before.ID != "" {
		return before.ID
	}
	return o.p.Unit
}

func (o *serviceOp) state(unit string) (unitState, error) {
	out, err := o.s.Run.Run("systemctl", "show",
		"--property=Id,Names,LoadState,ActiveState,UnitFileState", "--", unit)
	if err != nil {
		return unitState{}, err
	}
	var st unitState
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "Id":
			st.ID = value
		case "Names":
			st.names = strings.Fields(value)
		case "LoadState":
			st.LoadState = value
		case "ActiveState":
			st.ActiveState = value
		case "UnitFileState":
			st.UnitFileState = value
		}
	}
	return st, nil
}

func (o *serviceOp) Snapshot() (json.RawMessage, error) {
	st, err := o.state(o.id)
	if err != nil {
		return nil, err
	}
	if st.LoadState != "loaded" {
		return nil, refuse("%s is not a loaded unit (%s)", o.p.Unit, st.LoadState)
	}
	return mustJSON(st), nil
}

func (o *serviceOp) Apply() error {
	id, err := o.identify()
	if err != nil {
		return err
	}
	if id != o.id {
		return refuse("%s now means %s, not %s", o.p.Unit, id, o.id)
	}
	if _, err := o.s.Run.Run("systemctl", "stop", "--", o.id); err != nil {
		return err
	}
	if o.p.Disable {
		if _, err := o.s.Run.Run("systemctl", "disable", "--", o.id); err != nil {
			return err
		}
	}
	return nil
}

func (o *serviceOp) Verify(snapshot json.RawMessage) (bool, error) {
	var before unitState
	if err := json.Unmarshal(snapshot, &before); err != nil {
		return false, fmt.Errorf("the unit snapshot is unreadable: %w", err)
	}
	st, err := o.state(o.unit(before))
	if err != nil {
		return false, err
	}
	if st.ActiveState != "inactive" && st.ActiveState != "failed" {
		return false, nil
	}
	if o.p.Disable && st.UnitFileState != "disabled" {
		return false, nil
	}
	return true, nil
}

func (o *serviceOp) Rollback(snapshot json.RawMessage) error {
	var before unitState
	if err := json.Unmarshal(snapshot, &before); err != nil {
		return fmt.Errorf("the unit snapshot is unreadable: %w", err)
	}
	unit := o.unit(before)
	if o.p.Disable && before.UnitFileState == "enabled" {
		if _, err := o.s.Run.Run("systemctl", "enable", "--", unit); err != nil {
			return err
		}
	}
	if before.ActiveState == "active" {
		if _, err := o.s.Run.Run("systemctl", "start", "--", unit); err != nil {
			return err
		}
	}
	after, err := o.state(unit)
	if err != nil {
		return err
	}
	if before.ActiveState == "active" && after.ActiveState != "active" {
		return fmt.Errorf("%s did not return to active", unit)
	}
	if o.p.Disable && before.UnitFileState == "enabled" && after.UnitFileState != "enabled" {
		return fmt.Errorf("%s did not return to enabled", unit)
	}
	return nil
}
