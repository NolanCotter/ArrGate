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
	for _, id := range []string{"sabnzbd", "bazarr", "qbittorrent", "jellyfin", "plex", "emby", "audiobookshelf", "seerr"} {
		if !Supports(id) {
			t.Fatalf("%s should have a native readiness probe", id)
		}
	}
	// Servarr applications are covered by the Servarr adapter, never here.
	for _, id := range []string{"sonarr", "radarr", "lidarr", "prowlarr"} {
		if Supports(id) {
			t.Fatalf("%s must not claim an unsupported native readiness probe", id)
		}
	}
}

func TestCheckReadyJellyfinSendsTokenHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/System/Info" || r.Header.Get("X-Emby-Token") != "key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"Version":"10.9.11"}`))
	}))
	defer server.Close()
	if err := CheckReady(context.Background(), server.Client(), "jellyfin", server.URL, "key"); err != nil {
		t.Fatal(err)
	}
}

func TestCheckReadyEmbyRejectsEmptyVersion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Version":""}`))
	}))
	defer server.Close()
	if err := CheckReady(context.Background(), server.Client(), "emby", server.URL, "key"); err == nil {
		t.Fatal("expected empty-version failure")
	}
}

func TestCheckReadySeerrUsesAPIKeyHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/settings/main" || r.Header.Get("X-Api-Key") != "key" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	if err := CheckReady(context.Background(), server.Client(), "seerr", server.URL, "key"); err != nil {
		t.Fatal(err)
	}
}

func TestCheckReadyPlexUsesTokenHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/library/sections" || r.Header.Get("X-Plex-Token") != "key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`<MediaContainer/>`))
	}))
	defer server.Close()
	if err := CheckReady(context.Background(), server.Client(), "plex", server.URL, "key"); err != nil {
		t.Fatal(err)
	}
}

func TestCheckReadyAudiobookshelfUsesBearerToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/libraries" || r.Header.Get("Authorization") != "Bearer key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"libraries":[]}`))
	}))
	defer server.Close()
	if err := CheckReady(context.Background(), server.Client(), "audiobookshelf", server.URL, "key"); err != nil {
		t.Fatal(err)
	}
}

func TestCheckReadyQBittorrentSessionLogin(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/auth/login":
			if err := r.ParseForm(); err != nil || r.Form.Get("username") != "admin" || r.Form.Get("password") != "pass" {
				_, _ = w.Write([]byte("Fails."))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "session", Path: "/"})
			_, _ = w.Write([]byte("Ok."))
		case "/api/v2/app/version":
			cookie, err := r.Cookie("SID")
			if err != nil || cookie.Value != "session" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte("v4.6.5"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	if err := CheckReady(context.Background(), server.Client(), "qbittorrent", server.URL, "admin:pass"); err != nil {
		t.Fatal(err)
	}
}

func TestCheckReadyQBittorrentRejectsBadCredentials(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Fails."))
	}))
	defer server.Close()
	err := CheckReady(context.Background(), server.Client(), "qbittorrent", server.URL, "admin:wrong")
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected login rejection, got %v", err)
	}
}

func TestCheckReadyQBittorrentAcceptsV5NoContentLogin(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "session", Path: "/"})
			w.WriteHeader(http.StatusNoContent)
		case "/api/v2/app/version":
			_, _ = w.Write([]byte("v5.0.0"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	if err := CheckReady(context.Background(), server.Client(), "qbittorrent", server.URL, "admin:pass"); err != nil {
		t.Fatal(err)
	}
}

func TestCheckReadyQBittorrentRequiresUsernamePasswordSecret(t *testing.T) {
	if err := CheckReady(context.Background(), nil, "qbittorrent", "http://127.0.0.1:8080", "no-colon"); err == nil {
		t.Fatal("expected secret-shape failure")
	}
}
