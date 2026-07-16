package catalog

import "testing"

func TestMediaServersDoNotRecommendGenericForwardAuth(t *testing.T) {
	for _, id := range []string{"jellyfin", "plex", "emby", "audiobookshelf"} {
		p, err := Get(id)
		if err != nil || p.RecommendedStrategy == "forward_auth_plus_native" {
			t.Fatalf("%s: %#v %v", id, p, err)
		}
	}
}
