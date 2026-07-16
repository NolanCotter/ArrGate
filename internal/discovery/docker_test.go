package discovery

import "testing"

func TestConfigMountPathUsesBindMountedConfigDirectory(t *testing.T) {
	got := configMountPath([]engineMount{{Type: "volume", Source: "sonarr-data", Destination: "/config"}, {Type: "bind", Source: "/srv/sonarr", Destination: "/config"}})
	if got == "" {
		t.Fatal("expected config.xml path for bind mount")
	}
	if none := configMountPath([]engineMount{{Type: "volume", Source: "sonarr-data", Destination: "/config"}}); none != "" {
		t.Fatalf("volume mounts must not be guessed as host paths: %q", none)
	}
}
