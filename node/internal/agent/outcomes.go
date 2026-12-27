package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/MinatoNami/project-athena/node/internal/client"
)

const outcomeRetention = 24 * time.Hour

type savedOutcome struct {
	Payload   string    `json:"payload"`
	Signature string    `json:"signature"`
	SavedAt   time.Time `json:"saved_at"`
}

// outcomes keeps each signed grant result until core has accepted it, so a task
// that core delivers again gets the original answer and is not run again.
type outcomes struct {
	path  string
	saved map[string]savedOutcome
}

func openOutcomes(dir string) (*outcomes, error) {
	o := &outcomes{path: filepath.Join(dir, "grant-results.json"), saved: map[string]savedOutcome{}}
	raw, err := os.ReadFile(o.path)
	if errors.Is(err, os.ErrNotExist) {
		return o, nil
	}
	if err != nil {
		return o, err
	}
	if err := json.Unmarshal(raw, &o.saved); err != nil {
		o.saved = map[string]savedOutcome{}
		return o, fmt.Errorf("%s is corrupt: %w", o.path, err)
	}
	if o.saved == nil {
		o.saved = map[string]savedOutcome{}
	}
	return o, nil
}

func (o *outcomes) get(taskID string) (client.GrantResult, bool) {
	saved, ok := o.saved[taskID]
	return client.GrantResult{TaskID: taskID, Payload: saved.Payload, Signature: saved.Signature}, ok
}

func (o *outcomes) put(r client.GrantResult, now time.Time) error {
	for id, saved := range o.saved {
		if saved.SavedAt.Add(outcomeRetention).Before(now) {
			delete(o.saved, id)
		}
	}
	o.saved[r.TaskID] = savedOutcome{Payload: r.Payload, Signature: r.Signature, SavedAt: now}
	return o.write()
}

func (o *outcomes) drop(taskID string) error {
	if _, ok := o.saved[taskID]; !ok {
		return nil
	}
	delete(o.saved, taskID)
	return o.write()
}

func (o *outcomes) write() error {
	raw, err := json.Marshal(o.saved)
	if err != nil {
		return err
	}
	tmp := o.path + ".tmp"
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
	return os.Rename(tmp, o.path)
}
