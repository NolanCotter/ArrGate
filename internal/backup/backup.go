package backup

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Manifest struct {
	CreatedAt time.Time `json:"created_at"`
	Files     []Entry   `json:"files"`
}
type Entry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

func Create(destination string, files []string) (Manifest, error) {
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return Manifest{}, err
	}
	out, err := os.Create(destination)
	if err != nil {
		return Manifest{}, err
	}
	defer out.Close()
	zw := zip.NewWriter(out)
	manifest := Manifest{CreatedAt: time.Now().UTC()}
	for _, source := range files {
		info, err := os.Stat(source)
		if err != nil {
			return Manifest{}, err
		}
		if info.IsDir() {
			return Manifest{}, fmt.Errorf("backup source %s is a directory", source)
		}
		in, err := os.Open(source)
		if err != nil {
			return Manifest{}, err
		}
		h := sha256.New()
		w, err := zw.Create(filepath.Base(source))
		if err == nil {
			_, err = io.Copy(io.MultiWriter(w, h), in)
		}
		closeErr := in.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return Manifest{}, err
		}
		manifest.Files = append(manifest.Files, Entry{Path: filepath.Base(source), SHA256: hex.EncodeToString(h.Sum(nil)), Size: info.Size()})
	}
	if err := zw.Close(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}
func Verify(path string) error {
	r, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer r.Close()
	if len(r.File) == 0 {
		return fmt.Errorf("backup has no files")
	}
	for _, f := range r.File {
		if strings.Contains(f.Name, "..") || filepath.IsAbs(f.Name) {
			return fmt.Errorf("unsafe archive path %q", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, rc)
		closeErr := rc.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	return nil
}
