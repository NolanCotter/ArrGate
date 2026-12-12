package authentik

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	BaseURL, Token string
	HTTP           *http.Client
}

type ProxyProvider struct {
	PK           int      `json:"pk"`
	Name         string   `json:"name"`
	InternalHost string   `json:"internal_host"`
	ExternalHost string   `json:"external_host"`
	Mode         string   `json:"mode"`
	Outposts     []string `json:"outpost_set"`
}
type providerPage struct {
	Results []ProxyProvider `json:"results"`
}
type Application struct {
	PK       string `json:"pk"`
	Name     string `json:"name"`
	Slug     string `json:"slug"`
	Provider int    `json:"provider"`
}
type ForwardAuthPlan struct{ ProviderName, ApplicationName, ApplicationSlug, ExternalHost, AuthenticationFlow, AuthorizationFlow, InvalidationFlow string }
type ManagedResources struct {
	Provider           ProxyProvider
	ProviderCreated    bool
	ApplicationSlug    string
	ApplicationCreated bool
	// Outpost lifecycle (deleted first on rollback: it references
	// the providers).
	OutpostPK      string
	OutpostCreated bool
}

// Outpost is an Authentik proxy outpost serving one or more proxy
// providers.
type Outpost struct {
	PK        string `json:"pk"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Providers []int  `json:"providers"`
}

type outpostPage struct {
	Results []Outpost `json:"results"`
}

// OutpostPlan describes the proxy outpost ArrGate ensures exists and
// binds to the given proxy providers.
type OutpostPlan struct {
	Name        string
	ProviderPKs []int
}

func (c Client) Validate(ctx context.Context) error {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("authentik URL must be HTTPS")
	}
	req, err := c.request(ctx, http.MethodGet, "/api/v3/core/users/me/")
	if err != nil {
		return err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("authentik API: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("authentik API returned %s", resp.Status)
	}
	return nil
}

// FindProxyProvider lists the real Authentik proxy provider resource by exact name.
// It is read-only and can be safely used during discovery/plan.
func (c Client) FindProxyProvider(ctx context.Context, name string) (*ProxyProvider, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("provider name is required")
	}
	req, err := c.request(ctx, http.MethodGet, "/api/v3/providers/proxy/?name__iexact="+url.QueryEscape(name))
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("list Authentik proxy providers: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("authentik proxy provider list returned %s", resp.Status)
	}
	var page providerPage
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		return nil, fmt.Errorf("decode Authentik proxy providers: %w", err)
	}
	if len(page.Results) == 0 {
		return nil, nil
	}
	if len(page.Results) > 1 {
		return nil, fmt.Errorf("authentik returned multiple proxy providers named %q", name)
	}
	return &page.Results[0], nil
}

// EnsureForwardAuthApplication creates only ArrGate's named proxy provider and
// application. Existing resources must exactly match the requested endpoint;
// otherwise it refuses to overwrite them and reports drift.
func (c Client) EnsureForwardAuthApplication(ctx context.Context, plan ForwardAuthPlan) (ProxyProvider, bool, error) {
	resources, err := c.EnsureForwardAuthApplicationWithResult(ctx, plan)
	return resources.Provider, resources.ProviderCreated, err
}
func (c Client) EnsureForwardAuthApplicationWithResult(ctx context.Context, plan ForwardAuthPlan) (ManagedResources, error) {
	if err := plan.validate(); err != nil {
		return ManagedResources{}, err
	}
	p, err := c.FindProxyProvider(ctx, plan.ProviderName)
	if err != nil {
		return ManagedResources{}, err
	}
	createdProvider := false
	if p == nil {
		p, err = c.createProvider(ctx, plan)
		if err != nil {
			return ManagedResources{}, err
		}
		createdProvider = true
	} else if p.Mode != "forward_single" || p.ExternalHost != plan.ExternalHost {
		return ManagedResources{}, fmt.Errorf("existing provider %q does not match ArrGate's requested forward-auth endpoint", plan.ProviderName)
	}
	createdApplication, err := c.ensureApplication(ctx, plan, *p)
	if err != nil {
		if createdProvider {
			_ = c.deleteProvider(ctx, p.PK)
		}
		return ManagedResources{}, err
	}
	return ManagedResources{Provider: *p, ProviderCreated: createdProvider, ApplicationSlug: plan.ApplicationSlug, ApplicationCreated: createdApplication}, nil
}

// FindOutpost lists the real Authentik outpost resource by exact name.
// It is read-only and safe during discovery/plan.
func (c Client) FindOutpost(ctx context.Context, name string) (*Outpost, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("outpost name is required")
	}
	req, err := c.request(ctx, http.MethodGet, "/api/v3/outposts/instances/?name__iexact="+url.QueryEscape(name))
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("list Authentik outposts: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("authentik outpost list returned %s", resp.Status)
	}
	var page outpostPage
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		return nil, fmt.Errorf("decode Authentik outposts: %w", err)
	}
	if len(page.Results) == 0 {
		return nil, nil
	}
	if len(page.Results) > 1 {
		return nil, fmt.Errorf("authentik returned multiple outposts named %q", name)
	}
	return &page.Results[0], nil
}

// EnsureOutpost creates the named proxy outpost bound to the requested
// providers, or verifies an existing one matches exactly. Drift (wrong
// type or provider set) is refused rather than overwritten, matching
// the provider/application policy.
func (c Client) EnsureOutpost(ctx context.Context, plan OutpostPlan) (Outpost, bool, error) {
	if strings.TrimSpace(plan.Name) == "" {
		return Outpost{}, false, fmt.Errorf("authentik outpost name is required")
	}
	if len(plan.ProviderPKs) == 0 {
		return Outpost{}, false, fmt.Errorf("authentik outpost %q requires at least one provider", plan.Name)
	}
	existing, err := c.FindOutpost(ctx, plan.Name)
	if err != nil {
		return Outpost{}, false, err
	}
	if existing != nil {
		if existing.Type != "proxy" || !sameIntSet(existing.Providers, plan.ProviderPKs) {
			return Outpost{}, false, fmt.Errorf("existing outpost %q does not match ArrGate's requested provider set; refusing to overwrite", plan.Name)
		}
		return *existing, false, nil
	}
	body := map[string]any{"name": plan.Name, "type": "proxy", "providers": plan.ProviderPKs}
	var out Outpost
	if err := c.postJSON(ctx, "/api/v3/outposts/instances/", body, http.StatusCreated, &out); err != nil {
		return Outpost{}, false, err
	}
	return out, true, nil
}

func sameIntSet(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	counts := map[int]int{}
	for _, v := range a {
		counts[v]++
	}
	for _, v := range b {
		counts[v]--
		if counts[v] < 0 {
			return false
		}
	}
	return true
}

func (c Client) deleteOutpost(ctx context.Context, pk string) error {
	req, err := c.request(ctx, http.MethodDelete, "/api/v3/outposts/instances/"+url.PathEscape(pk)+"/")
	if err != nil {
		return err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("delete Authentik outpost returned %s", resp.Status)
	}
	return nil
}

func (c Client) RemoveCreated(ctx context.Context, r ManagedResources) error {
	if r.OutpostCreated {
		if err := c.deleteOutpost(ctx, r.OutpostPK); err != nil {
			return err
		}
	}
	if r.ApplicationCreated {
		if err := c.deleteApplication(ctx, r.ApplicationSlug); err != nil {
			return err
		}
	}
	if r.ProviderCreated {
		return c.deleteProvider(ctx, r.Provider.PK)
	}
	return nil
}
func (p ForwardAuthPlan) validate() error {
	for label, value := range map[string]string{"provider name": p.ProviderName, "application name": p.ApplicationName, "application slug": p.ApplicationSlug, "external host": p.ExternalHost, "authentication flow": p.AuthenticationFlow, "authorization flow": p.AuthorizationFlow, "invalidation flow": p.InvalidationFlow} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("authentik %s is required", label)
		}
	}
	u, err := url.Parse(p.ExternalHost)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("authentik external host must be an HTTPS URL")
	}
	return nil
}
func (c Client) createProvider(ctx context.Context, p ForwardAuthPlan) (*ProxyProvider, error) {
	body := map[string]any{"name": p.ProviderName, "authentication_flow": p.AuthenticationFlow, "authorization_flow": p.AuthorizationFlow, "invalidation_flow": p.InvalidationFlow, "external_host": p.ExternalHost, "mode": "forward_single", "intercept_header_auth": false}
	var out ProxyProvider
	if err := c.postJSON(ctx, "/api/v3/providers/proxy/", body, http.StatusCreated, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
func (c Client) ensureApplication(ctx context.Context, p ForwardAuthPlan, provider ProxyProvider) (bool, error) {
	req, err := c.request(ctx, http.MethodGet, "/api/v3/core/applications/"+url.PathEscape(p.ApplicationSlug)+"/")
	if err != nil {
		return false, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return false, err
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		body := map[string]any{"name": p.ApplicationName, "slug": p.ApplicationSlug, "provider": provider.PK, "meta_launch_url": p.ExternalHost, "policy_engine_mode": "all"}
		if err := c.postJSON(ctx, "/api/v3/core/applications/", body, http.StatusCreated, &Application{}); err != nil {
			return false, err
		}
		return true, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("authentik application lookup returned %s", resp.Status)
	}
	var app Application
	if err := json.NewDecoder(resp.Body).Decode(&app); err != nil {
		return false, err
	}
	if app.Provider != provider.PK {
		return false, fmt.Errorf("existing application %q points to a different provider", p.ApplicationSlug)
	}
	return false, nil
}
func (c Client) deleteApplication(ctx context.Context, slug string) error {
	req, err := c.request(ctx, http.MethodDelete, "/api/v3/core/applications/"+url.PathEscape(slug)+"/")
	if err != nil {
		return err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("delete Authentik application returned %s", resp.Status)
	}
	return nil
}
func (c Client) deleteProvider(ctx context.Context, id int) error {
	req, err := c.request(ctx, http.MethodDelete, fmt.Sprintf("/api/v3/providers/proxy/%d/", id))
	if err != nil {
		return err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("delete Authentik provider returned %s", resp.Status)
	}
	return nil
}
func (c Client) postJSON(ctx context.Context, path string, body any, expected int, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := c.requestWithBody(ctx, http.MethodPost, path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != expected {
		return fmt.Errorf("authentik POST %s returned %s", path, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
func (c Client) request(ctx context.Context, method, path string) (*http.Request, error) {
	return c.requestWithBody(ctx, method, path, nil)
}
func (c Client) requestWithBody(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	base := strings.TrimSuffix(c.BaseURL, "/")
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return nil, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}
func (c Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second}
}
