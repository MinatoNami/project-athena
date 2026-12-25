package helper

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

type fakeRunner struct {
	calls     [][]string
	installed map[string]bool
	nftRules  []nftRule
	nextRule  int64
	tableUp   bool
	chains    []string
	units     map[string]*unitState
	aliases   map[string]string
	onShow    func()
	pkgVer    string
	pkgHeld   bool
	failOn    string
	keepRule  bool
}

type nftRule struct {
	chain   string
	handle  int64
	comment string
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{
		installed: map[string]bool{"nft": true, "systemctl": true},
		units: map[string]*unitState{
			"nginx.service": {LoadState: "loaded", ActiveState: "active", UnitFileState: "enabled"},
		},
		nextRule: 1,
	}
}

func (f *fakeRunner) Have(name string) bool { return f.installed[name] }

func (f *fakeRunner) Run(name string, args ...string) (string, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	joined := strings.Join(call, " ")
	if f.failOn != "" && strings.HasPrefix(joined, f.failOn) {
		return "", fmt.Errorf("injected failure: %s", joined)
	}
	switch name {
	case "nft":
		return f.nft(args)
	case "systemctl":
		return f.systemctl(args)
	case "dpkg-query", "rpm":
		return f.pkgVer, nil
	case "apt-mark":
		switch args[0] {
		case "showhold":
			if f.pkgHeld {
				return "openssl\n", nil
			}
			return "", nil
		case "hold":
			f.pkgHeld = true
		case "unhold":
			f.pkgHeld = false
		}
		return "", nil
	case "apt-get":
		_, version, _ := strings.Cut(args[len(args)-1], "=")
		f.pkgVer = version
		return "", nil
	case "dnf":
		f.pkgVer = strings.TrimPrefix(args[len(args)-1], "openssl-")
		return "", nil
	}
	return "", fmt.Errorf("unexpected binary %s", name)
}

func (f *fakeRunner) nft(args []string) (string, error) {
	joined := strings.Join(args, " ")
	switch {
	case joined == "-j list tables":
		if !f.tableUp {
			return `{"nftables":[{"table":{"family":"ip","name":"athena_helper"}}]}`, nil
		}
		return `{"nftables":[{"table":{"family":"inet","name":"athena_helper"}}]}`, nil
	case strings.HasPrefix(joined, "-j list table"):
		if !f.tableUp {
			return "", fmt.Errorf("no such table")
		}
		items := []map[string]any{}
		for _, chain := range f.chains {
			items = append(items, map[string]any{"chain": map[string]any{
				"family": "inet", "table": nftTable, "name": chain,
			}})
		}
		raw, _ := json.Marshal(map[string]any{"nftables": items})
		return string(raw), nil
	case strings.HasPrefix(joined, "add table"):
		f.tableUp = true
		return "", nil
	case strings.HasPrefix(joined, "add chain"):
		f.chains = append(f.chains, args[4])
		return "", nil
	case strings.HasPrefix(joined, "add rule"):
		comment, err := strconv.Unquote(args[len(args)-1])
		if err != nil {
			return "", err
		}
		f.nftRules = append(f.nftRules, nftRule{chain: args[4], handle: f.nextRule, comment: comment})
		f.nextRule++
		return "", nil
	case strings.HasPrefix(joined, "-j -a list chain"):
		if !f.tableUp {
			return "", fmt.Errorf("no such table")
		}
		items := []map[string]any{{"metainfo": map[string]any{"version": "1.0.9"}}}
		for _, r := range f.nftRules {
			if r.chain == args[len(args)-1] {
				items = append(items, map[string]any{"rule": map[string]any{
					"family": "inet", "table": nftTable, "chain": r.chain,
					"handle": r.handle, "comment": r.comment,
				}})
			}
		}
		raw, _ := json.Marshal(map[string]any{"nftables": items})
		return string(raw), nil
	case strings.HasPrefix(joined, "delete rule"):
		if f.keepRule {
			return "", nil
		}
		handle, _ := strconv.ParseInt(args[len(args)-1], 10, 64)
		kept := f.nftRules[:0]
		for _, r := range f.nftRules {
			if r.handle != handle {
				kept = append(kept, r)
			}
		}
		f.nftRules = kept
		return "", nil
	}
	return "", fmt.Errorf("unexpected nft %s", joined)
}

func (f *fakeRunner) systemctl(args []string) (string, error) {
	unit := args[len(args)-1]
	if args[0] == "show" && f.onShow != nil {
		defer f.onShow()
	}
	names := []string{unit}
	if id, ok := f.aliases[unit]; ok {
		names = []string{id, unit}
		unit = id
	}
	st, ok := f.units[unit]
	if !ok {
		st = &unitState{LoadState: "not-found", ActiveState: "inactive", UnitFileState: ""}
	}
	switch args[0] {
	case "show":
		return fmt.Sprintf("Id=%s\nNames=%s\nLoadState=%s\nActiveState=%s\nUnitFileState=%s\n",
			unit, strings.Join(names, " "), st.LoadState, st.ActiveState, st.UnitFileState), nil
	case "stop":
		st.ActiveState = "inactive"
	case "start":
		st.ActiveState = "active"
	case "disable":
		st.UnitFileState = "disabled"
	case "enable":
		st.UnitFileState = "enabled"
	}
	return "", nil
}

func (f *fakeRunner) argv() []string {
	out := make([]string, len(f.calls))
	for i, c := range f.calls {
		out[i] = strings.Join(c, " ")
	}
	return out
}

type fakeDocker struct {
	containers map[string]*ContainerInfo
	calls      []string
}

func (d *fakeDocker) Inspect(name string) (ContainerInfo, error) {
	c, ok := d.containers[name]
	if !ok {
		for _, candidate := range d.containers {
			if candidate.ID == name {
				c, ok = candidate, true
			}
		}
	}
	if !ok {
		return ContainerInfo{}, refuse("docker: not found")
	}
	copied := *c
	copied.Networks = map[string]Endpoint{}
	for k, v := range c.Networks {
		copied.Networks[k] = v
	}
	return copied, nil
}

func (d *fakeDocker) find(id string) *ContainerInfo {
	for _, c := range d.containers {
		if c.ID == id {
			return c
		}
	}
	return nil
}

func (d *fakeDocker) Disconnect(network, id string) error {
	d.calls = append(d.calls, "disconnect "+network+" "+id)
	delete(d.find(id).Networks, network)
	return nil
}

func (d *fakeDocker) Connect(network, id string, endpoint Endpoint) error {
	d.calls = append(d.calls, "connect "+network+" "+id+" "+strings.Join(endpoint.Aliases, ","))
	d.find(id).Networks[network] = endpoint
	return nil
}
