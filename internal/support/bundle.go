package support

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NolanCotter/ArrGate/internal/config"
	"github.com/NolanCotter/ArrGate/internal/discovery"
)

type Contents struct {
	Archive string   `json:"archive"`
	Files   []string `json:"files"`
}

// Create writes a support archive containing only explicitly redacted configuration,
// discovery metadata, and selected logs. It never reads the keyring or secret files.
func Create(destination string, cfg config.Config, report discovery.Report, logPath string) (Contents, error) {
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return Contents{}, err
	}
	f, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return Contents{}, err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	out := Contents{Archive: destination}
	redacted, err := redactedConfig(cfg)
	if err != nil {
		return Contents{}, err
	}
	if err := add(zw, "arrgate.redacted.yaml", redacted); err != nil {
		return Contents{}, err
	}
	out.Files = append(out.Files, "arrgate.redacted.yaml")
	discoveryJSON := []byte(fmt.Sprintf("%#v\n", report))
	if err := add(zw, "discovery.txt", discoveryJSON); err != nil {
		return Contents{}, err
	}
	out.Files = append(out.Files, "discovery.txt")
	if b, err := os.ReadFile(logPath); err == nil {
		if err := add(zw, "logs/arrgate.jsonl", redactLog(b)); err != nil {
			return Contents{}, err
		}
		out.Files = append(out.Files, "logs/arrgate.jsonl")
	} else if !os.IsNotExist(err) {
		return Contents{}, err
	}
	if err := add(zw, "manifest.txt", []byte("created_at="+time.Now().UTC().Format(time.RFC3339)+"\nsecrets=excluded\n")); err != nil {
		return Contents{}, err
	}
	out.Files = append(out.Files, "manifest.txt")
	if err := zw.Close(); err != nil {
		return Contents{}, err
	}
	return out, nil
}
func add(zw *zip.Writer, name string, data []byte) error {
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}
func redactedConfig(c config.Config) ([]byte, error) {
	clone := c
	clone.Identity.TokenSecretRef = "[REDACTED_REFERENCE]"
	return clone.Marshal()
}
func redactLog(raw []byte) []byte {
	lines := bytes.Split(raw, []byte("\n"))
	for i, line := range lines {
		lower := strings.ToLower(string(line))
		if strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "authorization") {
			lines[i] = []byte("{\"redacted\":true}")
		}
	}
	return bytes.Join(lines, []byte("\n"))
}
