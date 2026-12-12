package proxy

import (
	"github.com/NolanCotter/ArrGate/internal/config"
	"strings"
	"testing"
)

func TestTraefikDynamicChainsHeaderStripBeforeAuth(t *testing.T) {
	c := config.Default()
	c.Proxy.Provider = "traefik"
	c.Identity.BaseURL = "https://auth.example.test"
	c.Policies["admins"] = config.Policy{}
	c.Applications["sonarr"] = config.Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "admins", API: config.API{Exposure: "internal"}}
	got, err := TraefikDynamic(c)
	s := string(got)
	if err != nil || !strings.Contains(s, "arrgate-sonarr-strip\n          - arrgate-sonarr-auth") || !strings.Contains(s, "trustForwardHeader: false") {
		t.Fatalf("%v %s", err, s)
	}
}
