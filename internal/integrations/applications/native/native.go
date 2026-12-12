// Package native contains the bounded readiness probes ArrGate can run for
// non-Servarr applications that expose a documented API-key endpoint. It does
// not modify their configuration: every remaining application keeps its native
// authentication, so these checks only prove the data plane answers with the
// configured key.
package native

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type probe struct {
	path     string
	queryKey string // query parameter carrying the API key, if any
	header   string // header carrying the API key, if any
	validate func(io.Reader) error
}

var probes = map[string]probe{
	// SABnzbd's documented API returns JSON version information. A bad key is
	// reported as HTTP 200 with {"status": false, "error": "..."}.
	"sabnzbd": {
		path:     "/api",
		queryKey: "apikey",
		validate: validateSABnzbd,
	},
	// Bazarr's documented API authenticates the apikey query parameter and
	// answers 401 for a wrong key.
	"bazarr": {
		path:     "/api/system/status",
		queryKey: "apikey",
		validate: func(r io.Reader) error { return nil },
	},
}

// Supports reports whether ArrGate has a documented readiness probe for the
// application ID. IDs absent here either keep native auth with no safe probe
// (qBittorrent needs a session login) or are covered by the Servarr adapter.
func Supports(id string) bool {
	_, ok := probes[id]
	return ok
}

// CheckReady calls the application's documented status endpoint with its API
// key. The URL is the already-configured private application endpoint.
func CheckReady(ctx context.Context, client *http.Client, id, baseURL, apiKey string) error {
	p, ok := probes[id]
	if !ok {
		return fmt.Errorf("unsupported native readiness probe %q", id)
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	base, err := url.Parse(baseURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return fmt.Errorf("invalid %s API URL", id)
	}
	base.Path = strings.TrimRight(base.Path, "/") + p.path
	query := base.Query()
	if p.queryKey != "" {
		query.Set(p.queryKey, apiKey)
	}
	if id == "sabnzbd" {
		query.Set("mode", "version")
		query.Set("output", "json")
	}
	base.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return err
	}
	if p.header != "" && apiKey != "" {
		req.Header.Set(p.header, apiKey)
	}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s readiness request: %w", id, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s readiness endpoint returned %s", id, response.Status)
	}
	return p.validate(response.Body)
}

func validateSABnzbd(body io.Reader) error {
	var payload struct {
		Status  *bool  `json:"status"`
		Version string `json:"version"`
		Error   string `json:"error"`
	}
	if err := json.NewDecoder(body).Decode(&payload); err != nil {
		return fmt.Errorf("decode SABnzbd readiness: %w", err)
	}
	if payload.Status != nil && !*payload.Status {
		if payload.Error == "" {
			payload.Error = "API key rejected"
		}
		return fmt.Errorf("SABnzbd readiness: %s", payload.Error)
	}
	if payload.Version == "" {
		return fmt.Errorf("SABnzbd readiness: empty version")
	}
	return nil
}
