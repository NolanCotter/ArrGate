package proxy

import (
	"github.com/NolanCotter/ArrGate/internal/config"
	"strings"
	"testing"
)

func TestSnippetStripsSpoofedHeaders(t *testing.T) {
	c := config.Default()
	c.Identity.BaseURL = "https://auth.example.test"
	c.Policies["admins"] = config.Policy{}
	c.Applications["sonarr"] = config.Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "admins", API: config.API{Exposure: "internal"}}
	got, err := CaddySnippet(c)
	if err != nil || !strings.Contains(string(got), "request_header -X-Authentik-Username") {
		t.Fatalf("%v: %s", err, got)
	}
}
func TestAutheliaSnippetUsesForwardAuthEndpoint(t *testing.T) {
	c := config.Default()
	c.Identity.Provider = "authelia"
	c.Identity.BaseURL = "https://auth.example.test"
	c.Identity.ForwardAuthURL = "http://authelia:9091"
	c.Policies["admins"] = config.Policy{}
	c.Applications["sonarr"] = config.Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "admins", API: config.API{Exposure: "internal"}}
	got, err := CaddySnippet(c)
	if err != nil || !strings.Contains(string(got), "uri /api/authz/forward-auth") || strings.Contains(string(got), "outpost.goauthentik") {
		t.Fatalf("%v: %s", err, got)
	}
}
