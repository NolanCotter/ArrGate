//go:build e2e

// Live container-backed coverage for the native readiness probes.
//
// Exercised only when the per-application env vars are set, which
// test/e2e-native.sh does by booting disposable containers one at a time
// (image removed afterwards unless it predated the run). All seeded
// credentials are synthetic; no real secret is committed.
package native

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
)

func liveProbe(t *testing.T, app string) (string, string) {
	t.Helper()
	base := os.Getenv("ARRGATE_E2E_" + app + "_URL")
	key := os.Getenv("ARRGATE_E2E_" + app + "_KEY")
	if base == "" {
		t.Skipf("set ARRGATE_E2E_%s_URL (test/e2e-native.sh) to run live", app)
	}
	return base, key
}

func check(t *testing.T, app, base, key string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := CheckReady(ctx, &http.Client{Timeout: 15 * time.Second}, app, base, key); err != nil {
		t.Fatalf("live %s readiness: %v", app, err)
	}
}

func TestE2EQBittorrentLive(t *testing.T) {
	base, key := liveProbe(t, "QBITTORRENT")
	check(t, "qbittorrent", base, key)
}

func TestE2EJellyfinLive(t *testing.T) {
	base, key := liveProbe(t, "JELLYFIN")
	check(t, "jellyfin", base, key)
}

func TestE2EEmbyLive(t *testing.T) {
	base, key := liveProbe(t, "EMBY")
	check(t, "emby", base, key)
}

func TestE2ESeerrLive(t *testing.T) {
	base, key := liveProbe(t, "SEERR")
	check(t, "seerr", base, key)
}

func TestE2EPlexLive(t *testing.T) {
	base, key := liveProbe(t, "PLEX")
	check(t, "plex", base, key)
}

func TestE2EAudiobookshelfLive(t *testing.T) {
	base, key := liveProbe(t, "AUDIOBOOKSHELF")
	check(t, "audiobookshelf", base, key)
}

func TestE2ESABnzbdLive(t *testing.T) {
	base, key := liveProbe(t, "SABNZBD")
	check(t, "sabnzbd", base, key)
}

func TestE2EBazarrLive(t *testing.T) {
	base, key := liveProbe(t, "BAZARR")
	check(t, "bazarr", base, key)
}
