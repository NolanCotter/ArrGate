//go:build e2e

// Authenticated live end-to-end coverage for the Authentik adapter.
//
// It is exercised only when both ARRGATE_AUTHENTIK_E2E_BASE_URL and
// ARRGATE_AUTHENTIK_E2E_TOKEN are set, which test/e2e-authentik.sh does by
// booting a disposable ghcr.io/goauthentik/server stack and exporting the
// bootstrap token. Values are synthetic; no real secret is committed.
package authentik

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestE2EAuthentikLive(t *testing.T) {
	baseURL := os.Getenv("ARRGATE_AUTHENTIK_E2E_BASE_URL")
	token := os.Getenv("ARRGATE_AUTHENTIK_E2E_TOKEN")
	if baseURL == "" || token == "" {
		t.Skip("set ARRGATE_AUTHENTIK_E2E_BASE_URL and ARRGATE_AUTHENTIK_E2E_TOKEN (test/e2e-authentik.sh) to run the live Authentik test")
	}
	httpClient := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	client := Client{BaseURL: baseURL, Token: token, HTTP: httpClient}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	if err := client.Validate(ctx); err != nil {
		t.Fatalf("Validate against live Authentik: %v", err)
	}

	flows := e2eFlows(t, ctx, client,
		"default-authentication-flow",
		"default-provider-authorization-implicit-consent",
		"default-invalidation-flow")

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	providerName := "arrgate-e2e-provider-" + suffix
	applicationSlug := "arrgate-e2e-app-" + suffix
	groupName := "arrgate-e2e-group-" + suffix
	policyName := "arrgate-e2e-policy-" + suffix
	outpostName := "arrgate-e2e-outpost-" + suffix

	// A superuser group must never be adopted, only refused. Create one
	// explicitly so the drift policy is tested against the real API.
	e2ePost(t, ctx, client, "/api/v3/core/groups/", map[string]any{"name": groupName + "-super", "is_superuser": true})
	superGroup, err := client.FindGroup(ctx, groupName+"-super")
	if err != nil || superGroup == nil {
		t.Fatalf("find superuser group: %v %#v", err, superGroup)
	}
	defer func() { _ = client.DeleteGroup(context.Background(), superGroup.PK) }()
	if _, _, err := client.EnsureGroup(ctx, groupName+"-super"); err == nil || !strings.Contains(err.Error(), "superuser group") {
		t.Fatalf("expected superuser drift refusal, got %v", err)
	}

	group, created, err := client.EnsureGroup(ctx, groupName)
	if err != nil || !created || group.PK == "" {
		t.Fatalf("EnsureGroup create: %v created=%t %#v", err, created, group)
	}
	if again, createdAgain, err := client.EnsureGroup(ctx, groupName); err != nil || createdAgain || again.PK != group.PK {
		t.Fatalf("EnsureGroup adopt: %v created=%t %#v", err, createdAgain, again)
	}

	policy, policyCreated, err := client.EnsureExpressionPolicy(ctx, ExpressionPolicyPlan{Name: policyName, Expression: MFAExpression})
	if err != nil || !policyCreated || policy.PK == "" {
		t.Fatalf("EnsureExpressionPolicy create: %v created=%t %#v", err, policyCreated, policy)
	}
	if again, createdAgain, err := client.EnsureExpressionPolicy(ctx, ExpressionPolicyPlan{Name: policyName, Expression: MFAExpression}); err != nil || createdAgain || again.PK != policy.PK {
		t.Fatalf("EnsureExpressionPolicy adopt: %v created=%t %#v", err, createdAgain, again)
	}
	e2ePatch(t, ctx, client, "/api/v3/policies/expression/"+policy.PK+"/", map[string]any{"expression": "return True"})
	if _, _, err := client.EnsureExpressionPolicy(ctx, ExpressionPolicyPlan{Name: policyName, Expression: MFAExpression}); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("expected expression drift refusal, got %v", err)
	}
	e2ePatch(t, ctx, client, "/api/v3/policies/expression/"+policy.PK+"/", map[string]any{"expression": MFAExpression})

	resources, err := client.EnsureForwardAuthApplicationWithResult(ctx, ForwardAuthPlan{
		ProviderName:       providerName,
		ApplicationName:    "ArrGate E2E",
		ApplicationSlug:    applicationSlug,
		ExternalHost:       "https://arrgate-e2e.example.invalid",
		AuthenticationFlow: flows["default-authentication-flow"],
		AuthorizationFlow:  flows["default-provider-authorization-implicit-consent"],
		InvalidationFlow:   flows["default-invalidation-flow"],
	})
	if err != nil || !resources.ProviderCreated || !resources.ApplicationCreated || resources.Provider.PK == 0 {
		t.Fatalf("EnsureForwardAuthApplicationWithResult: %v %#v", err, resources)
	}
	// Second run must adopt, not duplicate.
	if adopted, err := client.EnsureForwardAuthApplicationWithResult(ctx, ForwardAuthPlan{
		ProviderName:       providerName,
		ApplicationName:    "ArrGate E2E",
		ApplicationSlug:    applicationSlug,
		ExternalHost:       "https://arrgate-e2e.example.invalid",
		AuthenticationFlow: flows["default-authentication-flow"],
		AuthorizationFlow:  flows["default-provider-authorization-implicit-consent"],
		InvalidationFlow:   flows["default-invalidation-flow"],
	}); err != nil || adopted.ProviderCreated || adopted.ApplicationCreated {
		t.Fatalf("second EnsureForwardAuthApplicationWithResult should adopt: %v %#v", err, adopted)
	}
	if drift, err := client.EnsureForwardAuthApplicationWithResult(ctx, ForwardAuthPlan{
		ProviderName:       providerName,
		ApplicationName:    "ArrGate E2E",
		ApplicationSlug:    applicationSlug,
		ExternalHost:       "https://drifted.example.invalid",
		AuthenticationFlow: flows["default-authentication-flow"],
		AuthorizationFlow:  flows["default-provider-authorization-implicit-consent"],
		InvalidationFlow:   flows["default-invalidation-flow"],
	}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected provider drift refusal, got %v %#v", err, drift)
	}

	outpost, outpostCreated, err := client.EnsureOutpost(ctx, OutpostPlan{Name: outpostName, ProviderPKs: []int{resources.Provider.PK}})
	if err != nil || !outpostCreated || outpost.PK == "" {
		t.Fatalf("EnsureOutpost: %v created=%t %#v", err, outpostCreated, outpost)
	}
	if again, createdAgain, err := client.EnsureOutpost(ctx, OutpostPlan{Name: outpostName, ProviderPKs: []int{resources.Provider.PK}}); err != nil || createdAgain || again.PK != outpost.PK {
		t.Fatalf("EnsureOutpost adopt: %v created=%t %#v", err, createdAgain, again)
	}

	cleanup := ManagedResources{
		OutpostPK: outpost.PK, OutpostCreated: true,
		Provider: resources.Provider, ProviderCreated: true,
		ApplicationSlug: applicationSlug, ApplicationCreated: true,
		PolicyPK: policy.PK, PolicyCreated: true,
		GroupPK: group.PK, GroupName: groupName, GroupCreated: true,
	}
	if err := client.RemoveCreated(ctx, cleanup); err != nil {
		t.Fatalf("RemoveCreated against live Authentik: %v", err)
	}
	for label, find := range map[string]func() error{
		"outpost": func() error { o, err := client.FindOutpost(ctx, outpostName); return e2eGone(o == nil, err) },
		"provider": func() error {
			p, err := client.FindProxyProvider(ctx, providerName)
			return e2eGone(p == nil, err)
		},
		"policy": func() error { p, err := client.FindExpressionPolicy(ctx, policyName); return e2eGone(p == nil, err) },
		"group":  func() error { g, err := client.FindGroup(ctx, groupName); return e2eGone(g == nil, err) },
	} {
		if err := find(); err != nil {
			t.Fatalf("%s still present after cleanup: %v", label, err)
		}
	}
}

func e2eGone(gone bool, err error) error {
	if err != nil {
		return err
	}
	if !gone {
		return fmt.Errorf("resource still found")
	}
	return nil
}

// e2eFlows resolves Authentik's default flow UUIDs by slug; provider creation
// rejects placeholder flow identifiers.
func e2eFlows(t *testing.T, ctx context.Context, client Client, slugs ...string) map[string]string {
	t.Helper()
	var page struct {
		Results []struct {
			PK   string `json:"pk"`
			Slug string `json:"slug"`
		} `json:"results"`
	}
	e2eGet(t, ctx, client, "/api/v3/flows/instances/", &page)
	found := map[string]string{}
	for _, flow := range page.Results {
		found[flow.Slug] = flow.PK
	}
	for _, slug := range slugs {
		if found[slug] == "" {
			t.Fatalf("live Authentik does not expose expected default flow %q (saw %d flows)", slug, len(page.Results))
		}
	}
	return found
}

func e2eGet(t *testing.T, ctx context.Context, client Client, path string, out any) {
	t.Helper()
	req, err := client.request(ctx, http.MethodGet, path)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.httpClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s returned %s", path, resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatal(err)
	}
}

func e2ePost(t *testing.T, ctx context.Context, client Client, path string, body map[string]any) {
	t.Helper()
	if err := client.postJSON(ctx, path, body, http.StatusCreated, &map[string]any{}); err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
}

func e2ePatch(t *testing.T, ctx context.Context, client Client, path string, body map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := client.requestWithBody(ctx, http.MethodPatch, path, strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.httpClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		t.Fatalf("PATCH %s returned %s", path, resp.Status)
	}
}
