package helper

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"time"
)

const (
	DefaultClockSkew   = 30 * time.Second
	DefaultMaxLifetime = 15 * time.Minute
	NodeTargetPrefix   = "node:"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type Grant struct {
	GrantID        string          `json:"grant_id"`
	ChangeRecordID string          `json:"change_record_id"`
	Action         string          `json:"action"`
	Target         string          `json:"target"`
	Parameters     json.RawMessage `json:"parameters"`
	DryRunHash     string          `json:"dry_run_hash"`
	IssuedAt       string          `json:"issued_at"`
	ExpiresAt      string          `json:"expires_at"`
	Nonce          string          `json:"nonce"`
	KeyID          string          `json:"key_id"`

	Issued  time.Time `json:"-"`
	Expires time.Time `json:"-"`
}

type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Reason }

func refuse(format string, args ...any) error {
	return &Refusal{Reason: fmt.Sprintf(format, args...)}
}

func KeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

func Authenticate(pub ed25519.PublicKey, payload, signature string) (*Grant, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, refuse("no grant public key is pinned")
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, refuse("grant signature is malformed")
	}
	if !ed25519.Verify(pub, []byte(payload), sig) {
		return nil, refuse("grant signature does not verify against the pinned grant key")
	}
	var g Grant
	dec := json.NewDecoder(bytes.NewReader([]byte(payload)))
	if err := dec.Decode(&g); err != nil {
		return nil, refuse("grant payload is not a JSON object")
	}
	for name, value := range map[string]string{
		"grant_id": g.GrantID, "change_record_id": g.ChangeRecordID, "action": g.Action,
		"target": g.Target, "dry_run_hash": g.DryRunHash, "issued_at": g.IssuedAt,
		"expires_at": g.ExpiresAt, "nonce": g.Nonce, "key_id": g.KeyID,
	} {
		if value == "" {
			return nil, refuse("grant field %s must be a non-empty string", name)
		}
	}
	if !uuidPattern.MatchString(g.GrantID) {
		return nil, refuse("grant_id is not a UUID")
	}
	if len(g.Parameters) == 0 || g.Parameters[0] != '{' {
		return nil, refuse("grant parameters must be an object")
	}
	if g.KeyID != KeyFingerprint(pub) {
		return nil, refuse("grant names a key this helper does not trust")
	}
	if g.Issued, err = time.Parse(time.RFC3339Nano, g.IssuedAt); err != nil {
		return nil, refuse("grant issued_at is not an RFC 3339 time")
	}
	if g.Expires, err = time.Parse(time.RFC3339Nano, g.ExpiresAt); err != nil {
		return nil, refuse("grant expires_at is not an RFC 3339 time")
	}
	return &g, nil
}

func (g *Grant) CheckNode(nodeID string) error {
	if g.Target != NodeTargetPrefix+nodeID {
		return refuse("grant targets %q, not this node", g.Target)
	}
	return nil
}

func (g *Grant) CheckTime(now time.Time, skew, maxLifetime time.Duration) error {
	if !g.Expires.After(g.Issued) {
		return refuse("grant expires before it is issued")
	}
	if g.Expires.Sub(g.Issued) > maxLifetime {
		return refuse("grant lifetime exceeds the helper maximum")
	}
	if g.Issued.After(now.Add(skew)) {
		return refuse("grant is issued in the future")
	}
	if !now.Before(g.Expires) {
		return refuse("grant has expired")
	}
	return nil
}
