package validation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/NolanCotter/ArrGate/internal/config"
)

func TestHeaderSpoofingFailsVerification(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Authentik-Username") != "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Location", "/login")
		w.WriteHeader(http.StatusFound)
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL)
	c := config.Default()
	c.Domains.Scheme = u.Scheme
	c.Policies["admins"] = config.Policy{}
	c.Applications["sonarr"] = config.Application{Enabled: true, Hostname: u.Host, Upstream: "http://sonarr:8989", Policy: "admins", API: config.API{Exposure: "internal"}}
	checks := VerifyBrowserRoutes(context.Background(), c)
	if len(checks) != 2 || checks[1].Status != "failed" {
		t.Fatalf("expected spoofing failure: %#v", checks)
	}
}
func TestIsInternalUpstream(t *testing.T) {
	if !IsInternalUpstream("http://sonarr:8989") || IsInternalUpstream("http://localhost:8989") || IsInternalUpstream("http://sonarr.example.test") {
		t.Fatal("unexpected internal upstream classification")
	}
}

func TestFailedCheckIncludesCriticalRemediation(t *testing.T) {
	result := failedCheck("spoof", "https://example.test", "unexpected 200", "strip headers")
	if result.Status != "failed" || result.Severity != "critical" || result.Remediation == "" {
		t.Fatalf("unexpected check result: %#v", result)
	}
}
