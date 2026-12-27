package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	JournalApplying   = "applying"
	JournalApplied    = "applied"
	JournalRolledBack = "rolled_back"
	JournalCancelled  = "cancelled"
	JournalStuck      = "rollback_failed"

	revocationRetention = 24 * time.Hour
)

type JournalEntry struct {
	Action     string          `json:"action"`
	Target     string          `json:"target"`
	Parameters json.RawMessage `json:"parameters"`
	State      string          `json:"state"`
	Snapshot   json.RawMessage `json:"snapshot,omitempty"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

type storeData struct {
	Nonces  map[string]time.Time     `json:"nonces"`
	Revoked map[string]time.Time     `json:"revoked"`
	Journal map[string]*JournalEntry `json:"journal"`
}

type Store struct {
	path    string
	data    storeData
	syncDir func(dir string) error
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "state.json"), syncDir: syncDirectory}
	raw, err := os.ReadFile(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(raw, &s.data); err != nil {
			return nil, fmt.Errorf("helper state %s is corrupt; refusing to start: %w", s.path, err)
		}
	}
	if s.data.Nonces == nil {
		s.data.Nonces = map[string]time.Time{}
	}
	if s.data.Revoked == nil {
		s.data.Revoked = map[string]time.Time{}
	}
	if s.data.Journal == nil {
		s.data.Journal = map[string]*JournalEntry{}
	}
	return s, nil
}

func (s *Store) save() error {
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	// The rename is durable only once the directory entry is on disk.
	if err := s.syncDir(filepath.Dir(s.path)); err != nil {
		return fmt.Errorf("cannot sync the helper state directory: %w", err)
	}
	return nil
}

func syncDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		d.Close()
		return err
	}
	return d.Close()
}

func (s *Store) prune(now time.Time, skew time.Duration) {
	for nonce, until := range s.data.Nonces {
		if until.Add(skew).Before(now) {
			delete(s.data.Nonces, nonce)
		}
	}
	for grant, seen := range s.data.Revoked {
		if seen.Add(revocationRetention).Before(now) {
			delete(s.data.Revoked, grant)
		}
	}
}

func (s *Store) ConsumeNonce(nonce string, expires, now time.Time, skew time.Duration) error {
	s.prune(now, skew)
	if _, seen := s.data.Nonces[nonce]; seen {
		return refuse("grant nonce was already used")
	}
	s.data.Nonces[nonce] = expires
	return s.save()
}

func (s *Store) AddRevoked(ids []string, now time.Time) error {
	changed := false
	for _, id := range ids {
		if !uuidPattern.MatchString(id) {
			continue
		}
		if _, ok := s.data.Revoked[id]; !ok {
			s.data.Revoked[id] = now
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.save()
}

func (s *Store) Revoked(id string) bool {
	_, ok := s.data.Revoked[id]
	return ok
}

func (s *Store) Entry(grantID string) *JournalEntry {
	return s.data.Journal[grantID]
}

// Later returns the entries that still stand on the host and changed it after this one.
func (s *Store) Later(grantID string) []*JournalEntry {
	since := s.data.Journal[grantID]
	if since == nil {
		return nil
	}
	var later []*JournalEntry
	for id, entry := range s.data.Journal {
		if id == grantID || !entry.UpdatedAt.After(since.UpdatedAt) {
			continue
		}
		switch entry.State {
		case JournalApplying, JournalApplied, JournalStuck:
			later = append(later, entry)
		}
	}
	return later
}

func (s *Store) Record(grantID string, entry *JournalEntry, now time.Time) error {
	entry.UpdatedAt = now
	s.data.Journal[grantID] = entry
	return s.save()
}
