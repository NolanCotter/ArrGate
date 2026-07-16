package transaction

import (
	"github.com/arrgate/arrgate/internal/state"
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
