// Package servarr handles the conservative, shared configuration surface used
// by Sonarr, Radarr, and Prowlarr. It deliberately does not alter their SQLite
// databases or API keys.
package servarr

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/NolanCotter/ArrGate/internal/integrations/applications/arr"
)

type Update struct {
	Path     string
	Original []byte
	Updated  []byte
}

func Supports(id string) bool {
	switch id {
	case "sonarr", "radarr", "prowlarr", "lidarr", "readarr":
		return true
	default:
		return false
	}
}

// StageExternalAuthentication prepares config.xml for the native External
// authentication mode. The caller owns the atomic replacement and backup.
func StageExternalAuthentication(path string) (Update, error) {
	if path == "" {
		return Update{}, fmt.Errorf("servarr config path is required")
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return Update{}, fmt.Errorf("read Servarr config: %w", err)
	}
	updated, err := arr.SetAuthenticationBytes(original, "External")
	if err != nil {
		return Update{}, fmt.Errorf("set Servarr external authentication: %w", err)
	}
	return Update{Path: path, Original: original, Updated: updated}, nil
}

// CheckReady verifies the documented Servarr system-status endpoint with a
// native API key, after the container has been recreated.
func CheckReady(ctx context.Context, client *http.Client, baseURL, apiKey string) error {
	if client == nil {
		client = http.DefaultClient
	}
	base, err := url.Parse(baseURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return fmt.Errorf("invalid Servarr API URL")
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/v3/system/status"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return err
	}
	if apiKey != "" {
		req.Header.Set("X-Api-Key", apiKey)
	}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("servarr readiness request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("servarr readiness endpoint returned %s", response.Status)
	}
	return nil
}
