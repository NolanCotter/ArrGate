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
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

type probe struct {
	path         string
	queryKey     string // query parameter carrying the API key, if any
	header       string // header carrying the API key, if any
	headerPrefix string // prepended to the key in the header value, if any
	validate     func(io.Reader) error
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
	// Jellyfin authenticates API keys in the X-Emby-Token header; a wrong
	// key answers 401.
	"jellyfin": {
		path:     "/System/Info",
		header:   "X-Emby-Token",
		validate: validateVersionedInfo,
	},
	// Emby shares Jellyfin's API ancestry: same header, same shape.
	"emby": {
		path:     "/System/Info",
		header:   "X-Emby-Token",
		validate: validateVersionedInfo,
	},
	// Seerr (Overseerr/Jellyseerr) authenticates the X-Api-Key header;
	// /api/v1/settings/main is only reachable with a valid admin key.
	"seerr": {
		path:     "/api/v1/settings/main",
		header:   "X-Api-Key",
		validate: func(r io.Reader) error { return nil },
	},
	// Plex answers 401 on a wrong X-Plex-Token for library endpoints.
	"plex": {
		path:     "/library/sections",
		header:   "X-Plex-Token",
		validate: func(r io.Reader) error { return nil },
	},
	// Audiobookshelf API keys are bearer tokens.
	"audiobookshelf": {
		path:         "/api/libraries",
		header:       "Authorization",
		headerPrefix: "Bearer ",
		validate:     func(r io.Reader) error { return nil },
	},
}

// Supports reports whether ArrGate has a documented readiness probe for the
// application ID. IDs absent here either keep native auth with no safe probe
// (qBittorrent needs a session login) or are covered by the Servarr adapter.
func Supports(id string) bool {
	if id == "qbittorrent" {
		return true
	}
	_, ok := probes[id]
	return ok
}

// CheckReady calls the application's documented status endpoint with its API
// key. The URL is the already-configured private application endpoint.
func CheckReady(ctx context.Context, client *http.Client, id, baseURL, apiKey string) error {
	if id == "qbittorrent" {
		return checkQBittorrentReady(ctx, client, baseURL, apiKey)
	}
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
		req.Header.Set(p.header, p.headerPrefix+apiKey)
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

// validateVersionedInfo requires a JSON body with a non-empty Version
// (Jellyfin/Emby /System/Info shape).
func validateVersionedInfo(body io.Reader) error {
	var payload struct {
		Version string `json:"Version"`
	}
	if err := json.NewDecoder(body).Decode(&payload); err != nil {
		return fmt.Errorf("decode server info: %w", err)
	}
	if payload.Version == "" {
		return fmt.Errorf("server info: empty Version")
	}
	return nil
}

// qBittorrent has no API-key endpoint: readiness is a session login with the
// configured credentials followed by a version call that only succeeds when
// the session is real. The key secret for qbittorrent is the documented
// "username:password" pair — the application keeps native auth, so the probe
// only proves the data plane answers with the configured credentials.
func checkQBittorrentReady(ctx context.Context, client *http.Client, baseURL, secret string) error {
	username, password, ok := strings.Cut(secret, ":")
	if !ok || username == "" {
		return fmt.Errorf("qbittorrent readiness: key secret must be 'username:password'")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	probe := *client
	if probe.Jar == nil {
		jar, err := cookiejar.New(nil)
		if err != nil {
			return err
		}
		probe.Jar = jar
	}
	base := strings.TrimRight(baseURL, "/")
	login, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v2/auth/login",
		strings.NewReader(url.Values{"username": {username}, "password": {password}}.Encode()))
	if err != nil {
		return err
	}
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := probe.Do(login)
	if err != nil {
		return fmt.Errorf("qbittorrent login request: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if err != nil {
		return fmt.Errorf("qbittorrent login read: %w", err)
	}
	// v4 answers 200 with "Ok."; v5 answers 204. Anything else is a refusal
	// (wrong credentials answer 200 with "Fails." — hence the body check).
	if resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) != "Ok." {
		return fmt.Errorf("qbittorrent login rejected: %s", strings.TrimSpace(string(body)))
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("qbittorrent login returned %s", resp.Status)
	}
	version, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v2/app/version", nil)
	if err != nil {
		return err
	}
	vresp, err := probe.Do(version)
	if err != nil {
		return fmt.Errorf("qbittorrent version request: %w", err)
	}
	defer vresp.Body.Close()
	if vresp.StatusCode != http.StatusOK {
		return fmt.Errorf("qbittorrent version endpoint returned %s", vresp.Status)
	}
	return nil
}
