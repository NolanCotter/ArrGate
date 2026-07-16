package state

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

type Store struct{ Root string }

func Open(root string) (Store, error) {
	if root == "" {
		root = ".arrgate"
	}
	for _, d := range []string{"transactions", "backups", "recovery", "logs"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0700); err != nil {
			return Store{}, fmt.Errorf("create state directory: %w", err)
		}
	}
	return Store{Root: root}, nil
}
func (s Store) Path(parts ...string) string {
	return filepath.Join(append([]string{s.Root}, parts...)...)
}
func NewID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
