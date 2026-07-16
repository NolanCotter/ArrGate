package audit

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactsSensitiveFields(t *testing.T) {
	var b bytes.Buffer
	l := RedactedWriter(&b, false)
	l.Info("test", slog.String("api_token", "value"), slog.String("operation", "apply"))
	got := b.String()
	if strings.Contains(got, "value") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("unexpected log: %s", got)
	}
}
