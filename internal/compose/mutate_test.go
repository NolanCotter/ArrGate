package compose

import (
	"strings"
	"testing"
)

func TestMutatePreservesVolumesAndRemovesOnlyProtectedPorts(t *testing.T) {
	in := []byte("services:\n  caddy:\n    image: caddy\n  sonarr:\n    image: sonarr\n    ports: ['8989:8989']\n    volumes: ['./data:/config']\nnetworks:\n  existing: {}\n")
	out, r, err := Mutate(in, Mutation{ProxyService: "caddy", ProtectedServices: []string{"sonarr"}, ProxyNetwork: "arrgate-proxy", BackendNetwork: "arrgate-backend", RemovePublishedPorts: true})
	s := string(out)
	if err != nil || !strings.Contains(s, "./data:/config") || strings.Contains(s, "8989:8989") || len(r.RemovedPorts) != 1 {
		t.Fatalf("%v %#v %s", err, r, s)
	}
	if !strings.Contains(s, "arrgate-backend") {
		t.Fatalf("protected service must be attached to backend network: %s", s)
	}
}

func TestMutateRemovesLongFormPortsAndPreservesMappingNetworks(t *testing.T) {
	in := []byte("services:\n  caddy:\n    image: caddy\n    networks:\n      existing: {}\n  radarr:\n    image: radarr\n    ports:\n      - target: 7878\n        published: '7878'\n        protocol: tcp\n    environment:\n      TZ: UTC\n    healthcheck:\n      test: ['CMD', 'true']\nvolumes:\n  radarr: {}\n")
	out, r, err := Mutate(in, Mutation{ProxyService: "caddy", ProtectedServices: []string{"radarr"}, ProxyNetwork: "arrgate-proxy", BackendNetwork: "arrgate-backend", RemovePublishedPorts: true})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "published") || !strings.Contains(s, "TZ: UTC") || !strings.Contains(s, "healthcheck") || !strings.Contains(s, "volumes:") {
		t.Fatalf("unexpected mutation: %s", s)
	}
	if got, want := r.RemovedPorts, []string{"radarr"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("removed ports = %#v, want %#v", got, want)
	}
}
