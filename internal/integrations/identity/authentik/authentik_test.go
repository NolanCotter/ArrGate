package authentik

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFindProxyProviderUsesBearerAndExactName(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Errorf("missing bearer auth")
		}
		if !strings.Contains(r.URL.RawQuery, "name__iexact=arrgate-sonarr") {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"results":[{"pk":7,"name":"arrgate-sonarr","mode":"forward_single"}]}`))
	}))
	defer s.Close()
	p, err := (Client{BaseURL: s.URL, Token: "secret", HTTP: s.Client()}).FindProxyProvider(context.Background(), "arrgate-sonarr")
	if err != nil || p == nil || p.PK != 7 {
		t.Fatalf("%v %#v", err, p)
	}
}

func TestEnsureForwardAuthApplicationCreatesProviderThenApplication(t *testing.T) {
	requests := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v3/providers/proxy/"):
			_, _ = w.Write([]byte(`{"results":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v3/providers/proxy/":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["mode"] != "forward_single" || body["external_host"] != "https://sonarr.example.test" {
				t.Errorf("unexpected provider body %#v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"pk":9,"name":"arrgate-sonarr","external_host":"https://sonarr.example.test","mode":"forward_single"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/core/applications/arrgate-sonarr/":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v3/core/applications/":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"pk":"a","name":"Sonarr","slug":"arrgate-sonarr","provider":9}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer s.Close()
	p, created, err := (Client{BaseURL: s.URL, Token: "x", HTTP: s.Client()}).EnsureForwardAuthApplication(context.Background(), ForwardAuthPlan{ProviderName: "arrgate-sonarr", ApplicationName: "Sonarr", ApplicationSlug: "arrgate-sonarr", ExternalHost: "https://sonarr.example.test", AuthenticationFlow: "a", AuthorizationFlow: "b", InvalidationFlow: "c"})
	if err != nil || !created || p.PK != 9 || requests != 4 {
		t.Fatalf("err=%v created=%t provider=%#v requests=%d", err, created, p, requests)
	}
}

func TestRemoveCreatedDeletesApplicationBeforeProvider(t *testing.T) {
	var got []string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer s.Close()
	err := (Client{BaseURL: s.URL, HTTP: s.Client()}).RemoveCreated(context.Background(), ManagedResources{Provider: ProxyProvider{PK: 9}, ProviderCreated: true, ApplicationSlug: "arrgate-sonarr", ApplicationCreated: true})
	if err != nil || len(got) != 2 || got[0] != "DELETE /api/v3/core/applications/arrgate-sonarr/" || got[1] != "DELETE /api/v3/providers/proxy/9/" {
		t.Fatalf("err=%v got=%#v", err, got)
	}
}
