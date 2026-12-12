package recovery

import (
	"testing"
	"time"

	"github.com/NolanCotter/ArrGate/internal/state"
)

func TestExtendRenewsActiveLease(t *testing.T) {
	s, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lease, err := Enable(s, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := Extend(s, 2*time.Minute)
	if err != nil || renewed.ExpiresAt.Before(lease.ExpiresAt) {
		t.Fatalf("extend = %#v, %v", renewed, err)
	}
}
