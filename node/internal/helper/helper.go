package helper

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	OpApply    = "apply"
	OpVerify   = "verify"
	OpRollback = "rollback"

	StatusVerified       = "verified"
	StatusRolledBack     = "rolled_back"
	StatusRollbackFailed = "rollback_failed"
	StatusRefused        = "refused"
	StatusNotApplied     = "not_applied"
	StatusDrifted        = "drifted"
	StatusNothingApplied = "nothing_applied"
)

type Request struct {
	Op             string   `json:"op"`
	GrantPayload   string   `json:"grant_payload"`
	GrantSignature string   `json:"grant_signature"`
	Revoked        []string `json:"revoked"`
}

type Response struct {
	GrantID string          `json:"grant_id,omitempty"`
	Op      string          `json:"op"`
	Action  string          `json:"action,omitempty"`
	Status  string          `json:"status"`
	Reason  string          `json:"reason,omitempty"`
	Steps   []string        `json:"steps"`
	Before  json.RawMessage `json:"snapshot,omitempty"`
}

type Helper struct {
	NodeID      string
	GrantKey    ed25519.PublicKey
	Verbs       map[string]Verb
	Store       *Store
	Clock       func() time.Time
	ClockSkew   time.Duration
	MaxLifetime time.Duration

	mu sync.Mutex
}

func (h *Helper) now() time.Time {
	if h.Clock != nil {
		return h.Clock()
	}
	return time.Now()
}

func (h *Helper) skew() time.Duration {
	if h.ClockSkew > 0 {
		return h.ClockSkew
	}
	return DefaultClockSkew
}

func (h *Helper) lifetime() time.Duration {
	if h.MaxLifetime > 0 {
		return h.MaxLifetime
	}
	return DefaultMaxLifetime
}

func refusal(resp Response, err error) Response {
	resp.Status = StatusRefused
	resp.Reason = err.Error()
	return resp
}

func (h *Helper) Handle(req Request) Response {
	h.mu.Lock()
	defer h.mu.Unlock()

	resp := Response{Op: req.Op, Steps: []string{}}
	switch req.Op {
	case OpApply, OpVerify, OpRollback:
	default:
		return refusal(resp, refuse("unknown operation %q", req.Op))
	}
	now := h.now()
	if err := h.Store.AddRevoked(req.Revoked, now); err != nil {
		return refusal(resp, fmt.Errorf("cannot persist the revocation list: %w", err))
	}

	grant, err := Authenticate(h.GrantKey, req.GrantPayload, req.GrantSignature)
	if err != nil {
		return refusal(resp, err)
	}
	resp.GrantID, resp.Action = grant.GrantID, grant.Action
	if err := grant.CheckNode(h.NodeID); err != nil {
		return refusal(resp, err)
	}
	verb, ok := h.Verbs[grant.Action]
	if !ok {
		return refusal(resp, refuse("action %s is not enabled on this helper", grant.Action))
	}
	op, err := verb.Prepare(grant.GrantID, grant.Parameters)
	if err != nil {
		return refusal(resp, err)
	}

	switch req.Op {
	case OpApply:
		return h.apply(resp, grant, op, now)
	case OpVerify:
		return h.verify(resp, grant, op)
	default:
		return h.rollback(resp, grant, op, now)
	}
}

func (h *Helper) apply(resp Response, grant *Grant, op Operation, now time.Time) Response {
	if entry := h.Store.Entry(grant.GrantID); entry != nil {
		return h.reapply(resp, grant, op, entry)
	}
	if h.Store.Revoked(grant.GrantID) {
		return refusal(resp, refuse("grant %s has been revoked", grant.GrantID))
	}
	if err := grant.CheckTime(now, h.skew(), h.lifetime()); err != nil {
		return refusal(resp, err)
	}
	if err := h.Store.ConsumeNonce(grant.Nonce, grant.Expires, now, h.skew()); err != nil {
		return refusal(resp, err)
	}
	if err := op.Preflight(); err != nil {
		return refusal(resp, err)
	}

	resp.Steps = append(resp.Steps, "snapshot")
	snapshot, err := op.Snapshot()
	if err != nil {
		return refusal(resp, fmt.Errorf("snapshot failed, nothing was changed: %w", err))
	}
	resp.Before = snapshot
	entry := &JournalEntry{
		Action: grant.Action, Target: grant.Target, Parameters: grant.Parameters,
		State: JournalApplying, Snapshot: snapshot,
	}
	if err := h.Store.Record(grant.GrantID, entry, now); err != nil {
		return refusal(resp, fmt.Errorf("cannot journal the snapshot, nothing was changed: %w", err))
	}

	resp.Steps = append(resp.Steps, "apply")
	if err := op.Apply(); err != nil {
		return h.compensate(resp, grant, op, entry, "apply failed: "+err.Error())
	}
	resp.Steps = append(resp.Steps, "verify")
	verified, err := op.Verify(snapshot)
	if err != nil || !verified {
		reason := "verify failed"
		if err != nil {
			reason += ": " + err.Error()
		}
		return h.compensate(resp, grant, op, entry, reason)
	}
	entry.State = JournalApplied
	if err := h.Store.Record(grant.GrantID, entry, h.now()); err != nil {
		return h.compensate(resp, grant, op, entry, "cannot journal the applied state: "+err.Error())
	}
	resp.Status = StatusVerified
	return resp
}

// Core delivers a grant again when the answer to an earlier delivery was lost.
// Refusing would tell the executor that nothing is on the host, so the helper
// reports what its journal and the host say and never runs the change twice.
func (h *Helper) reapply(resp Response, grant *Grant, op Operation, entry *JournalEntry) Response {
	handled := fmt.Sprintf("grant %s was already handled (%s)", grant.GrantID, entry.State)
	if entry.State == JournalCancelled {
		return refusal(resp, refuse("%s", handled))
	}
	resp = h.verify(resp, grant, op)
	if resp.Reason != "" {
		handled += ": " + resp.Reason
	}
	resp.Reason = handled
	return resp
}

func (h *Helper) compensate(resp Response, grant *Grant, op Operation, entry *JournalEntry, reason string) Response {
	resp.Steps = append(resp.Steps, "rollback")
	resp.Reason = reason
	if err := op.Rollback(entry.Snapshot); err != nil {
		entry.State = JournalStuck
		_ = h.Store.Record(grant.GrantID, entry, h.now())
		resp.Status = StatusRollbackFailed
		resp.Reason = reason + "; rollback failed: " + err.Error()
		return resp
	}
	entry.State = JournalRolledBack
	_ = h.Store.Record(grant.GrantID, entry, h.now())
	resp.Status = StatusRolledBack
	return resp
}

func (h *Helper) verify(resp Response, grant *Grant, op Operation) Response {
	entry := h.Store.Entry(grant.GrantID)
	if entry == nil {
		resp.Status = StatusNotApplied
		return resp
	}
	if err := sameGrant(entry, grant); err != nil {
		return refusal(resp, err)
	}
	resp.Before = entry.Snapshot
	switch entry.State {
	case JournalApplied, JournalApplying:
	case JournalRolledBack, JournalCancelled:
		resp.Status = StatusRolledBack
		return resp
	default:
		resp.Status = StatusRollbackFailed
		return resp
	}
	if guard, ok := op.(slotGuard); ok {
		if err := guard.CheckOwner(h.Store.Later(grant.GrantID)); err != nil {
			resp.Status, resp.Reason = StatusDrifted, err.Error()
			return resp
		}
	}
	resp.Steps = append(resp.Steps, "verify")
	verified, err := op.Verify(entry.Snapshot)
	if err != nil || !verified {
		resp.Status = StatusDrifted
		if err != nil {
			resp.Reason = err.Error()
		}
		return resp
	}
	resp.Status = StatusVerified
	return resp
}

func (h *Helper) rollback(resp Response, grant *Grant, op Operation, now time.Time) Response {
	entry := h.Store.Entry(grant.GrantID)
	if entry == nil {
		cancelled := &JournalEntry{
			Action: grant.Action, Target: grant.Target, Parameters: grant.Parameters,
			State: JournalCancelled,
		}
		if err := h.Store.Record(grant.GrantID, cancelled, now); err != nil {
			return refusal(resp, fmt.Errorf("cannot journal the cancellation: %w", err))
		}
		resp.Status = StatusNothingApplied
		return resp
	}
	if err := sameGrant(entry, grant); err != nil {
		return refusal(resp, err)
	}
	resp.Before = entry.Snapshot
	switch entry.State {
	case JournalRolledBack:
		resp.Status = StatusRolledBack
		return resp
	case JournalCancelled:
		resp.Status = StatusNothingApplied
		return resp
	}
	if guard, ok := op.(slotGuard); ok {
		// The journal entry stays as it was: this grant's change was not undone.
		if err := guard.CheckOwner(h.Store.Later(grant.GrantID)); err != nil {
			return refusal(resp, fmt.Errorf("%w; nothing was rolled back", err))
		}
		if err := guard.CheckRollback(entry); err != nil {
			return refusal(resp, err)
		}
	}
	return h.compensate(resp, grant, op, entry, "rollback requested by the executor")
}

func sameGrant(entry *JournalEntry, grant *Grant) error {
	if entry.Action != grant.Action || entry.Target != grant.Target {
		return refuse("the journal entry for %s does not match the grant", grant.GrantID)
	}
	var stored, signed any
	if json.Unmarshal(entry.Parameters, &stored) != nil || json.Unmarshal(grant.Parameters, &signed) != nil {
		return refuse("the journal entry for %s is unreadable", grant.GrantID)
	}
	a, _ := json.Marshal(stored)
	b, _ := json.Marshal(signed)
	if string(a) != string(b) {
		return refuse("the journal entry for %s does not match the grant", grant.GrantID)
	}
	return nil
}

var ErrSameKey = errors.New("the grant key and the node-task key are the same key; refusing to start")

func CheckDistinctKeys(grantKey, nodeTaskKey ed25519.PublicKey) error {
	if len(grantKey) != ed25519.PublicKeySize {
		return fmt.Errorf("the pinned grant public key is not an Ed25519 key")
	}
	if string(grantKey) == string(nodeTaskKey) {
		return ErrSameKey
	}
	return nil
}
