package transaction

import (
	"github.com/NolanCotter/ArrGate/internal/state"
	"os"
	"path/filepath"
	"testing"
)

func TestRollbackRestoresFile(t *testing.T) {
	dir := t.TempDir()
	s, err := state.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "config")
	if err := os.WriteFile(target, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	tx, err := Begin(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.ReplaceFile(target, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old" {
		t.Fatalf("got %q", got)
	}
}

func TestRecordReconciliationPersistsWithJournal(t *testing.T) {
	s, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tx, err := Begin(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.RecordReconciliation(Reconciliation{Driver: "docker_compose", Directory: "/stack", ComposeFile: "/stack/compose.yaml", Services: []string{"caddy", "sonarr"}}); err != nil {
		t.Fatal(err)
	}
	journal, err := ReadJournal(s, tx.Journal.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(journal.Reconciliations) != 1 || journal.Reconciliations[0].Services[1] != "sonarr" {
		t.Fatalf("unexpected reconciliations: %#v", journal.Reconciliations)
	}
}

func TestListReturnsPersistedJournals(t *testing.T) {
	s, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Begin(s); err != nil {
		t.Fatal(err)
	}
	journals, err := List(s)
	if err != nil || len(journals) != 1 {
		t.Fatalf("list = %#v, %v", journals, err)
	}
}
