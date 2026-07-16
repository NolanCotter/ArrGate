package recovery

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/arrgate/arrgate/internal/state"
)

type Lease struct {
	Enabled         bool      `json:"enabled"`
	ExpiresAt       time.Time `json:"expires_at"`
	AllowedNetworks []string  `json:"allowed_networks"`
	Token           string    `json:"-"`
}

func Enable(s state.Store, duration time.Duration, allowed []string) (Lease, error) {
	if duration <= 0 {
		return Lease{}, fmt.Errorf("recovery duration must be positive")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return Lease{}, err
	}
	l := Lease{Enabled: true, ExpiresAt: time.Now().UTC().Add(duration), AllowedNetworks: allowed, Token: fmt.Sprintf("%x", b)}
	return l, write(s, l)
}
func Status(s state.Store) (Lease, error) {
	b, err := os.ReadFile(s.Path("recovery", "lease.json"))
	if os.IsNotExist(err) {
		return Lease{}, nil
	}
	if err != nil {
		return Lease{}, err
	}
	var l Lease
	if err := json.Unmarshal(b, &l); err != nil {
		return Lease{}, err
	}
	if l.Enabled && time.Now().After(l.ExpiresAt) {
		l.Enabled = false
		l.Token = ""
		if err := write(s, l); err != nil {
			return Lease{}, err
		}
	}
	return l, nil
}
func Disable(s state.Store) error { return write(s, Lease{}) }
func write(s state.Store, l Lease) error {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.Path("recovery", "lease.json"), b, 0600)
}
