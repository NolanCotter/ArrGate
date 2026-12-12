package proxy

import (
	"context"
	"strings"
	"testing"

	"github.com/NolanCotter/ArrGate/internal/config"
)

func nginxTestConfig(provider string) config.Config {
	c := config.Default()
	c.Proxy.Provider = "nginx"
	c.Identity.Provider = provider
	c.Identity.BaseURL = "https://auth.example.test"
	c.Policies["admins"] = config.Policy{}
	c.Applications["sonarr"] = config.Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "admins", API: config.API{Exposure: "internal"}}
	c.Applications["disabled"] = config.Application{Enabled: false, Hostname: "off.example.test", Upstream: "http://off:9000", Policy: "admins"}
	return c
}

func TestNginxServersAuthentik(t *testing.T) {
	got, err := NginxServers(nginxTestConfig("authentik"))
	s := string(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"server_name sonarr.example.test;",
		"auth_request /arrgate-auth;",
		"proxy_pass https://auth.example.test/outpost.goauthentik.io/auth/nginx;",
		"proxy_set_header X-Authentik-Username $arrgate_authentik_username;",
		"proxy_pass http://sonarr:8989;",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "off.example.test") {
		t.Fatalf("disabled application rendered:\n%s", s)
	}
	// Client-supplied identity headers must not be forwarded verbatim:
	// every identity proxy_set_header takes its value from an
	// auth_request_set variable, never from $http_*.
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, "proxy_set_header X-Authentik") && strings.Contains(line, "$http_") {
			t.Fatalf("spoofable identity header forwarded: %s", line)
		}
	}
}

func TestNginxServersAutheliaEndpoint(t *testing.T) {
	c := nginxTestConfig("authelia")
	c.Identity.ForwardAuthURL = "http://authelia:9091"
	got, err := NginxServers(c)
	s := string(got)
	if err != nil || !strings.Contains(s, "proxy_pass http://authelia:9091/api/authz/forward-auth;") {
		t.Fatalf("%v\n%s", err, s)
	}
	if !strings.Contains(s, "proxy_set_header Remote-User $arrgate_remote_user;") {
		t.Fatalf("missing Remote-User copy:\n%s", s)
	}
}

func TestNginxGeneratedRoutingAndGuard(t *testing.T) {
	name, _, err := Generated(nginxTestConfig("authentik"))
	if err != nil || name != "arrgate.nginx.conf" {
		t.Fatalf("name=%q err=%v", name, err)
	}
	c := nginxTestConfig("authentik")
	c.Proxy.Provider = "caddy"
	if _, err := NginxServers(c); err == nil {
		t.Fatal("expected provider guard error")
	}
}

type recordingRunner struct{ calls []string }

func (r *recordingRunner) Run(_ context.Context, bin string, args ...string) error {
	r.calls = append(r.calls, bin+" "+strings.Join(args, " "))
	return nil
}

func TestValidateAndReloadNginxOrder(t *testing.T) {
	r := &recordingRunner{}
	if err := ValidateAndReloadNginx(context.Background(), r, "nginx", "/etc/nginx/nginx.conf"); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 2 || !strings.HasPrefix(r.calls[0], "nginx -t") || !strings.Contains(r.calls[1], "-s reload") {
		t.Fatalf("calls=%#v", r.calls)
	}
}
