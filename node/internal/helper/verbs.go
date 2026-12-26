package helper

import (
	"bytes"
	"encoding/json"
	"sort"
)

const (
	ActionFirewallBlock      = "host.firewall_block"
	ActionServiceStop        = "host.service_stop"
	ActionContainerIsolate   = "host.container_isolate"
	ActionPackagePin         = "host.package_pin"
	ActionIndicatorBlock     = "indicator.block"
	ActionSensorPolicyApply  = "sensor.policy_apply"
	ActionSensorPolicyRemove = "sensor.policy_remove"
)

var AllActions = []string{
	ActionFirewallBlock, ActionServiceStop, ActionContainerIsolate, ActionPackagePin,
	ActionIndicatorBlock,
	ActionSensorPolicyApply, ActionSensorPolicyRemove,
}

type Verb interface {
	Prepare(grantID string, params json.RawMessage) (Operation, error)
}

type Operation interface {
	Preflight() error
	Snapshot() (json.RawMessage, error)
	Apply() error
	Verify(snapshot json.RawMessage) (bool, error)
	Rollback(snapshot json.RawMessage) error
}

// rollbackGuard is for an operation whose snapshot is of a slot that later grants
// can fill. It refuses a rollback that would undo them. Only a rollback requested
// afterwards asks: compensation for a failed apply runs before any other grant can.
type rollbackGuard interface {
	CheckRollback(entry *JournalEntry, later []*JournalEntry) error
}

func decodeParams(raw json.RawMessage, into any, keys ...string) error {
	var present map[string]json.RawMessage
	if err := json.Unmarshal(raw, &present); err != nil {
		return refuse("parameters must be an object")
	}
	want := append([]string(nil), keys...)
	got := make([]string, 0, len(present))
	for k := range present {
		got = append(got, k)
	}
	sort.Strings(want)
	sort.Strings(got)
	if len(want) != len(got) {
		return refuse("parameters must be exactly %v", want)
	}
	for i := range want {
		if want[i] != got[i] {
			return refuse("parameters must be exactly %v", want)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return refuse("parameters have the wrong types")
	}
	return nil
}

func mustJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return raw
}
