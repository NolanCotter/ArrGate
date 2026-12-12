package audit

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"

	"github.com/NolanCotter/ArrGate/internal/state"
)

var sensitive = regexp.MustCompile(`(?i)(token|secret|password|cookie|authorization|api[_-]?key)`)

func Logger(store state.Store, verbose bool) (*slog.Logger, func() error, error) {
	path := store.Path("logs", "arrgate.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, nil, err
	}
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewJSONHandler(f, &slog.HandlerOptions{Level: level, ReplaceAttr: redactAttribute})), f.Close, nil
}
func redactAttribute(_ []string, a slog.Attr) slog.Attr {
	if sensitive.MatchString(a.Key) {
		return slog.String(a.Key, "[REDACTED]")
	}
	return a
}
func RedactedWriter(w io.Writer, verbose bool) *slog.Logger {
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level, ReplaceAttr: redactAttribute}))
}
