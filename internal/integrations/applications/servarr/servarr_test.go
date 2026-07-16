package servarr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStageExternalAuthenticationLeavesOriginalUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.xml")
	original := []byte("<Config><AuthenticationMethod>Forms</AuthenticationMethod><ApiKey>secret</ApiKey></Config>")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	update, err := StageExternalAuthentication(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(update.Updated), ">External<") || string(update.Original) != string(original) {
		t.Fatalf("unexpected update: %#v", update)
	}
	stillOnDisk, err := os.ReadFile(path)
	if err != nil || string(stillOnDisk) != string(original) {
		t.Fatalf("stage mutated config: %v %s", err, stillOnDisk)
	}
}

func TestCheckReadyUsesNativeAPIKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v3/system/status" || r.Header.Get("X-Api-Key") != "key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	if err := CheckReady(context.Background(), server.Client(), server.URL, "key"); err != nil {
		t.Fatal(err)
	}
}

func TestSupportsIncludesLidarrAndReadarr(t *testing.T) {
	for _, id := range []string{"lidarr", "readarr"} {
		if !Supports(id) {
			t.Fatalf("%s should use the shared Servarr adapter", id)
		}
	}
}
