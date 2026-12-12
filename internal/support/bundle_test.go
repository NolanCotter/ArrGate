package support

import (
	"archive/zip"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NolanCotter/ArrGate/internal/config"
	"github.com/NolanCotter/ArrGate/internal/discovery"
)

func TestBundleNeverIncludesSecretReference(t *testing.T) {
	d := t.TempDir()
	c := config.Default()
	c.Identity.TokenSecretRef = "keyring:arrgate/token"
	path := filepath.Join(d, "bundle.zip")
	_, err := Create(path, c, discovery.Report{}, filepath.Join(d, "none"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, f := range r.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "keyring:arrgate/token") {
			t.Fatal("secret reference leaked")
		}
	}
}
