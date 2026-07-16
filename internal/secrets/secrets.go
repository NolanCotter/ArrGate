package secrets

import (
	"fmt"
	"strings"

	"github.com/zalando/go-keyring"
)

const service = "arrgate"

func Set(name, value string) error {
	if name == "" || value == "" {
		return fmt.Errorf("secret name and value are required")
	}
	return keyring.Set(service, name, value)
}
func Get(ref string) (string, error) {
	if !strings.HasPrefix(ref, "keyring:") {
		return "", fmt.Errorf("unsupported secret reference %q", ref)
	}
	key := strings.TrimPrefix(ref, "keyring:")
	key = strings.TrimPrefix(key, "arrgate/")
	return keyring.Get(service, key)
}
func Redact(value string) string {
	if value == "" {
		return ""
	}
	if len(value) <= 4 {
		return "[REDACTED]"
	}
	return value[:2] + "…" + value[len(value)-2:]
}
