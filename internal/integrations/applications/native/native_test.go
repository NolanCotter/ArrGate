package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckReadySABnzbdUsesDocumentedQuery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api" || r.URL.Query().Get("mode") != "version" || r.URL.Query().Get("output") != "json" || r.URL.Query().Get("apikey") != "key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"version":"4.3.2"}`))
	}))
	defer server.Close()
	if err := CheckReady(context.Background(), server.Client(), "sabnzbd", server.URL, "key"); err != nil {
		t.Fatal(err)
	}
}

func TestCheckReadySABnzbdRejectsWrongKeyInTwoHundredBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":false,"error":"API Key Incorrect"}`))
	}))
	defer server.Close()
	err := CheckReady(context.Background(), server.Client(), "sabnzbd", server.URL, "wrong")
	if err == nil || !strings.Contains(err.Error(), "API Key Incorrect") {
		t.Fatalf("expected wrong-key failure, got %v", err)
	}
}

func TestCheckReadyBazarrUsesAPIKeyAndStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/system/status" || r.URL.Query().Get("apikey") != "key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"bazarr_version":"1.4.5"}}`))
	}))
	defer server.Close()
	if err := CheckReady(context.Background(), server.Client(), "bazarr", server.URL, "key"); err != nil {
		t.Fatal(err)
	}
}

func TestSupportsIsDeliberatelyBounded(t *testing.T) {
	for _, id := range []string{"sabnzbd", "bazarr"} {
		if !Supports(id) {
			t.Fatalf("%s should have a native readiness probe", id)
		}
	}
	// qBittorrent's API requires a session login, and the media servers keep
	// native auth with no key-verifiable status endpoint.
	for _, id := range []string{"qbittorrent", "jellyfin", "plex", "emby", "audiobookshelf", "seerr", "sonarr"} {
		if Supports(id) {
			t.Fatalf("%s must not claim an unsupported native readiness probe", id)
		}
	}
}
