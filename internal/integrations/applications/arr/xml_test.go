package arr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetAuthentication(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.xml")
	_ = os.WriteFile(p, []byte("<Config><AuthenticationMethod>Forms</AuthenticationMethod></Config>"), 0600)
	got, err := SetAuthentication(p, "External")
	if err != nil || !strings.Contains(string(got), ">External<") {
		t.Fatalf("%v %s", err, got)
	}
}
