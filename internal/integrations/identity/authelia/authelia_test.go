package authelia

import (
	"context"
	"strings"
	"testing"

	"github.com/NolanCotter/ArrGate/internal/config"
)

func autheliaConfig() config.Config {
	c := config.Default()
	c.Identity.Provider = "authelia"
	c.Policies["admins"] = config.Policy{Groups: []string{"admins", "operators"}, Authentication: "two_factor"}
	c.Policies["open"] = config.Policy{Authentication: "password"}
	c.Applications["sonarr"] = config.Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "admins"}
	c.Applications["public"] = config.Application{Enabled: true, Hostname: "public.example.test", Upstream: "http://public:8080", Policy: "open"}
	c.Applications["off"] = config.Application{Enabled: false, Hostname: "off.example.test", Upstream: "http://off:9000", Policy: "open"}
	return c
}

func TestAccessControlRendersPoliciesAndGroups(t *testing.T) {
	got, err := AccessControl(autheliaConfig())
	s := string(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"default_policy: deny",
		"domain: sonarr.example.test",
		"policy: two_factor",
		"- group:admins",
		"- group:operators",
		"domain: public.example.test",
		"policy: one_factor",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "off.example.test") {
		t.Fatalf("disabled application rendered:\n%s", s)
	}
	// Deterministic order: public sorts before sonarr.
	if strings.Index(s, "public.example.test") > strings.Index(s, "sonarr.example.test") {
		t.Fatalf("rules not sorted:\n%s", s)
	}
}

func TestAccessControlGuards(t *testing.T) {
	c := autheliaConfig()
	c.Identity.Provider = "authentik"
	if _, err := AccessControl(c); err == nil {
		t.Fatal("expected provider guard error")
	}
	c = autheliaConfig()
	c.Applications["sonarr"] = config.Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "missing"}
	if _, err := AccessControl(c); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("expected unknown-policy error, got %v", err)
	}
	c = autheliaConfig()
	c.Policies["admins"] = config.Policy{Authentication: "bogus"}
	if _, err := AccessControl(c); err == nil {
		t.Fatal("expected unsupported authentication level error")
	}
}

type recordingRunner struct{ calls []string }

func (r *recordingRunner) Run(_ context.Context, bin string, args ...string) error {
	r.calls = append(r.calls, bin+" "+strings.Join(args, " "))
	return nil
}

func TestValidateConfigRunsAutheliaValidate(t *testing.T) {
	r := &recordingRunner{}
	if err := ValidateConfig(context.Background(), r, "authelia", "/etc/authelia/configuration.yml"); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 1 || r.calls[0] != "authelia validate-config --config /etc/authelia/configuration.yml" {
		t.Fatalf("calls=%#v", r.calls)
	}
	if err := ValidateConfig(context.Background(), r, "", "/etc/authelia/configuration.yml"); err == nil {
		t.Fatal("expected missing-binary error")
	}
}
