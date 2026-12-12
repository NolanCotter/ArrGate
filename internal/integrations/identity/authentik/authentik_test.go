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

func TestEnsureOutpostCreatesAndDetectsDrift(t *testing.T) {
	existing := ""
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v3/outposts/instances/"):
			if !strings.Contains(r.URL.RawQuery, "name__iexact=arrgate-outpost") {
				t.Errorf("unexpected query: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(existing))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v3/outposts/instances/":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["type"] != "proxy" {
				t.Errorf("unexpected outpost body %#v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"pk":"op-1","name":"arrgate-outpost","type":"proxy","providers":[9]}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer s.Close()
	client := Client{BaseURL: s.URL, Token: "x", HTTP: s.Client()}
	ctx := context.Background()

	existing = `{"results":[]}`
	outpost, created, err := client.EnsureOutpost(ctx, OutpostPlan{Name: "arrgate-outpost", ProviderPKs: []int{9}})
	if err != nil || !created || outpost.PK != "op-1" {
		t.Fatalf("create: %v created=%v %#v", err, created, outpost)
	}

	existing = `{"results":[{"pk":"op-1","name":"arrgate-outpost","type":"proxy","providers":[9]}]}`
	outpost, created, err = client.EnsureOutpost(ctx, OutpostPlan{Name: "arrgate-outpost", ProviderPKs: []int{9}})
	if err != nil || created || outpost.PK != "op-1" {
		t.Fatalf("existing match: %v created=%v %#v", err, created, outpost)
	}

	existing = `{"results":[{"pk":"op-1","name":"arrgate-outpost","type":"proxy","providers":[7]}]}`
	if _, _, err := client.EnsureOutpost(ctx, OutpostPlan{Name: "arrgate-outpost", ProviderPKs: []int{9}}); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("expected drift refusal, got %v", err)
	}

	if _, _, err := client.EnsureOutpost(ctx, OutpostPlan{Name: "arrgate-outpost"}); err == nil {
		t.Fatal("expected at-least-one-provider error")
	}
}

func TestRemoveCreatedDeletesOutpostFirst(t *testing.T) {
	var got []string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer s.Close()
	err := (Client{BaseURL: s.URL, HTTP: s.Client()}).RemoveCreated(context.Background(), ManagedResources{
		Provider: ProxyProvider{PK: 9}, ProviderCreated: true,
		ApplicationSlug: "arrgate-sonarr", ApplicationCreated: true,
		OutpostPK: "op-1", OutpostCreated: true,
	})
	want := []string{
		"DELETE /api/v3/outposts/instances/op-1/",
		"DELETE /api/v3/core/applications/arrgate-sonarr/",
		"DELETE /api/v3/providers/proxy/9/",
	}
	if err != nil || len(got) != len(want) {
		t.Fatalf("err=%v got=%#v", err, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order: got=%#v want=%#v", got, want)
		}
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

func TestFindGroupUsesExactNameAndRejectsDuplicates(t *testing.T) {
	body := `{"results":[{"pk":"g-1","name":"media-users","is_superuser":false}]}`
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Errorf("missing bearer auth")
		}
		if r.URL.Path != "/api/v3/core/groups/" || !strings.Contains(r.URL.RawQuery, "name__iexact=media-users") {
			t.Errorf("unexpected request %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(body))
	}))
	defer s.Close()
	client := Client{BaseURL: s.URL, Token: "secret", HTTP: s.Client()}
	group, err := client.FindGroup(context.Background(), "media-users")
	if err != nil || group == nil || group.PK != "g-1" {
		t.Fatalf("%v %#v", err, group)
	}
	body = `{"results":[{"pk":"g-1","name":"media-users"},{"pk":"g-2","name":"media-users"}]}`
	if _, err := client.FindGroup(context.Background(), "media-users"); err == nil || !strings.Contains(err.Error(), "multiple groups") {
		t.Fatalf("expected duplicate group error, got %v", err)
	}
}

func TestEnsureGroupCreatesThenRefusesSuperuserDrift(t *testing.T) {
	existing := `{"results":[]}`
	requests := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/core/groups/":
			_, _ = w.Write([]byte(existing))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v3/core/groups/":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["name"] != "media-users" || body["is_superuser"] != false {
				t.Errorf("unexpected group body %#v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"pk":"g-1","name":"media-users","is_superuser":false}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer s.Close()
	client := Client{BaseURL: s.URL, HTTP: s.Client()}
	ctx := context.Background()

	group, created, err := client.EnsureGroup(ctx, "media-users")
	if err != nil || !created || group.PK != "g-1" {
		t.Fatalf("create: %v created=%t %#v", err, created, group)
	}

	existing = `{"results":[{"pk":"g-1","name":"media-users","is_superuser":false}]}`
	group, created, err = client.EnsureGroup(ctx, "media-users")
	if err != nil || created || group.PK != "g-1" {
		t.Fatalf("adopt: %v created=%t %#v", err, created, group)
	}

	existing = `{"results":[{"pk":"g-admin","name":"media-users","is_superuser":true}]}`
	if _, _, err := client.EnsureGroup(ctx, "media-users"); err == nil || !strings.Contains(err.Error(), "superuser group") {
		t.Fatalf("expected superuser refusal, got %v", err)
	}
	if requests != 4 {
		t.Fatalf("unexpected request count %d", requests)
	}
}

func TestEnsureExpressionPolicyCreatesAdoptsAndDetectsDrift(t *testing.T) {
	existing := `{"results":[]}`
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/policies/expression/":
			if !strings.Contains(r.URL.RawQuery, "name__iexact=media-mfa") {
				t.Errorf("unexpected query: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(existing))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v3/policies/expression/":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["expression"] != MFAExpression || body["execution_logging"] != false {
				t.Errorf("unexpected policy body %#v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"pk":"p-1","name":"media-mfa","expression":"if not request.user:\n    return False\nreturn ak_user_has_authenticator(request.user)","execution_logging":false}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer s.Close()
	client := Client{BaseURL: s.URL, HTTP: s.Client()}
	ctx := context.Background()
	plan := ExpressionPolicyPlan{Name: "media-mfa", Expression: MFAExpression}

	policy, created, err := client.EnsureExpressionPolicy(ctx, plan)
	if err != nil || !created || policy.PK != "p-1" {
		t.Fatalf("create: %v created=%t %#v", err, created, policy)
	}

	existing = `{"results":[{"pk":"p-1","name":"media-mfa","expression":"# ArrGate-managed MFA policy: pass only with an enrolled authenticator.\r\nif not request.user or not request.user.is_authenticated:\r\n    return False\r\nreturn ak_user_has_authenticator(request.user)"}]}`
	policy, created, err = client.EnsureExpressionPolicy(ctx, plan)
	if err != nil || created || policy.PK != "p-1" {
		t.Fatalf("adopt: %v created=%t %#v", err, created, policy)
	}

	existing = `{"results":[{"pk":"p-1","name":"media-mfa","expression":"return True"}]}`
	if _, _, err := client.EnsureExpressionPolicy(ctx, plan); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("expected drift refusal, got %v", err)
	}
	if _, _, err := client.EnsureExpressionPolicy(ctx, ExpressionPolicyPlan{Name: "media-mfa"}); err == nil {
		t.Fatal("expected empty expression error")
	}
}

func TestMFAExpressionUsesAuthentikHelper(t *testing.T) {
	if !strings.Contains(MFAExpression, "ak_user_has_authenticator(request.user)") {
		t.Fatalf("MFA expression must use Authentik's documented helper: %s", MFAExpression)
	}
}

func TestRemoveCreatedDeletesPolicyAndGroupLast(t *testing.T) {
	var got []string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer s.Close()
	err := (Client{BaseURL: s.URL, HTTP: s.Client()}).RemoveCreated(context.Background(), ManagedResources{
		OutpostPK: "op-1", OutpostCreated: true,
		Provider: ProxyProvider{PK: 9}, ProviderCreated: true,
		ApplicationSlug: "arrgate-sonarr", ApplicationCreated: true,
		PolicyPK: "p-1", PolicyCreated: true,
		GroupPK: "g-1", GroupName: "media-users", GroupCreated: true,
	})
	want := []string{
		"DELETE /api/v3/outposts/instances/op-1/",
		"DELETE /api/v3/core/applications/arrgate-sonarr/",
		"DELETE /api/v3/providers/proxy/9/",
		"DELETE /api/v3/policies/expression/p-1/",
		"DELETE /api/v3/core/groups/g-1/",
	}
	if err != nil || len(got) != len(want) {
		t.Fatalf("err=%v got=%#v", err, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order: got=%#v want=%#v", got, want)
		}
	}
}

func TestRemoveCreatedResolvesJournalGroupByName(t *testing.T) {
	existing := `{"results":[{"pk":"g-1","name":"media-users"}]}`
	var got []string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(existing))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer s.Close()
	client := Client{BaseURL: s.URL, HTTP: s.Client()}
	ctx := context.Background()

	if err := client.RemoveCreated(ctx, ManagedResources{GroupName: "media-users", GroupCreated: true}); err != nil {
		t.Fatal(err)
	}
	want := []string{"GET /api/v3/core/groups/", "DELETE /api/v3/core/groups/g-1/"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got=%#v", got)
	}

	existing = `{"results":[]}`
	got = nil
	if err := client.RemoveCreated(ctx, ManagedResources{GroupName: "media-users", GroupCreated: true}); err != nil {
		t.Fatalf("already-absent group should be a no-op: %v", err)
	}
	if len(got) != 1 || got[0] != "GET /api/v3/core/groups/" {
		t.Fatalf("got=%#v", got)
	}
}
