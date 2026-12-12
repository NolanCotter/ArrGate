package transaction

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/NolanCotter/ArrGate/internal/state"
)

type FileAction struct {
	Target  string `json:"target"`
	Backup  string `json:"backup"`
	Existed bool   `json:"existed"`
}
type Journal struct {
	ID              string           `json:"id"`
	CreatedAt       time.Time        `json:"created_at"`
	Status          string           `json:"status"`
	Actions         []FileAction     `json:"actions"`
	Failure         string           `json:"failure,omitempty"`
	External        []ExternalAction `json:"external,omitempty"`
	Reconciliations []Reconciliation `json:"reconciliations,omitempty"`
}
type ExternalAction struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Created bool   `json:"created"`
}

// Reconciliation records the narrow runtime change needed after file rollback.
// It intentionally carries service names rather than a whole-stack command.
type Reconciliation struct {
	Driver      string   `json:"driver"`
	Directory   string   `json:"directory"`
	ComposeFile string   `json:"compose_file"`
	Services    []string `json:"services"`
}
type Transaction struct {
	store   state.Store
	Journal Journal
}

func Begin(store state.Store) (*Transaction, error) {
	id, err := state.NewID()
	if err != nil {
		return nil, err
	}
	t := &Transaction{store: store, Journal: Journal{ID: id, CreatedAt: time.Now().UTC(), Status: "running"}}
	return t, t.save()
}
func (t *Transaction) ReplaceFile(target string, data []byte, mode os.FileMode) error {
	backup := filepath.Join(t.store.Path("transactions", t.Journal.ID), fmt.Sprintf("%03d.bak", len(t.Journal.Actions)))
	if err := os.MkdirAll(filepath.Dir(backup), 0700); err != nil {
		return err
	}
	_, err := os.Stat(target)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if exists {
		b, err := os.ReadFile(target)
		if err != nil {
			return err
		}
		if err := atomicWrite(backup, b, 0600); err != nil {
			return err
		}
	}
	t.Journal.Actions = append(t.Journal.Actions, FileAction{Target: target, Backup: backup, Existed: exists})
	if err := atomicWrite(target, data, mode); err != nil {
		return err
	}
	return t.save()
}
func (t *Transaction) Commit() error { t.Journal.Status = "committed"; return t.save() }
func (t *Transaction) RecordExternal(action ExternalAction) error {
	t.Journal.External = append(t.Journal.External, action)
	return t.save()
}
func (t *Transaction) RecordReconciliation(reconciliation Reconciliation) error {
	t.Journal.Reconciliations = append(t.Journal.Reconciliations, reconciliation)
	return t.save()
}
func (t *Transaction) Fail(err error) error {
	t.Journal.Status = "failed"
	t.Journal.Failure = err.Error()
	if saveErr := t.save(); saveErr != nil {
		return saveErr
	}
	return t.Rollback()
}
func (t *Transaction) Rollback() error {
	for i := len(t.Journal.Actions) - 1; i >= 0; i-- {
		a := t.Journal.Actions[i]
		if a.Existed {
			b, err := os.ReadFile(a.Backup)
			if err != nil {
				return err
			}
			if err := atomicWrite(a.Target, b, 0600); err != nil {
				return err
			}
		} else if err := os.Remove(a.Target); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	t.Journal.Status = "rolled_back"
	return t.save()
}
func RollbackJournal(store state.Store, id string) error {
	j, err := ReadJournal(store, id)
	if err != nil {
		return err
	}
	if j.Status == "rolled_back" {
		return nil
	}
	return (&Transaction{store: store, Journal: j}).Rollback()
}
func ReadJournal(store state.Store, id string) (Journal, error) {
	b, err := os.ReadFile(store.Path("transactions", id+".json"))
	if err != nil {
		return Journal{}, err
	}
	var j Journal
	if err := json.Unmarshal(b, &j); err != nil {
		return Journal{}, err
	}
	return j, nil
}

// List returns all journals newest first for operator inspection.
func List(store state.Store) ([]Journal, error) {
	entries, err := os.ReadDir(store.Path("transactions"))
	if err != nil {
		return nil, err
	}
	journals := make([]Journal, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		journal, err := ReadJournal(store, strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return nil, fmt.Errorf("read transaction journal %s: %w", entry.Name(), err)
		}
		journals = append(journals, journal)
	}
	sort.Slice(journals, func(i, j int) bool { return journals[i].CreatedAt.After(journals[j].CreatedAt) })
	return journals, nil
}
func (t *Transaction) save() error {
	b, err := json.MarshalIndent(t.Journal, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(t.store.Path("transactions", t.Journal.ID+".json"), b, 0600)
}
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".arrgate-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}
