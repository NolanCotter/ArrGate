package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/NolanCotter/ArrGate/internal/integrations/applications/catalog"
)

type Config struct {
	Version      int                    `yaml:"version"`
	Installation Installation           `yaml:"installation"`
	Identity     Identity               `yaml:"identity"`
	Proxy        Proxy                  `yaml:"proxy"`
	Domains      Domains                `yaml:"domains"`
	Policies     map[string]Policy      `yaml:"policies"`
	Applications map[string]Application `yaml:"applications"`
	Recovery     Recovery               `yaml:"recovery"`
	Monitoring   Monitoring             `yaml:"monitoring"`
}

type Installation struct{ Name, Timezone string }
type Identity struct {
	Provider       string    `yaml:"provider"`
	Mode           string    `yaml:"mode"`
	BaseURL        string    `yaml:"base_url"`
	TokenSecretRef string    `yaml:"token_secret_ref"`
	ForwardAuthURL string    `yaml:"forward_auth_url"`
	Authentik      Authentik `yaml:"authentik"`
}
type Authentik struct {
	AuthenticationFlow string `yaml:"authentication_flow"`
	AuthorizationFlow  string `yaml:"authorization_flow"`
	InvalidationFlow   string `yaml:"invalidation_flow"`
}
type Proxy struct {
	Provider             string `yaml:"provider"`
	Mode                 string `yaml:"mode"`
	Network              string `yaml:"network"`
	BackendNetwork       string `yaml:"backend_network"`
	ManagedDir           string `yaml:"managed_dir"`
	ComposeFile          string `yaml:"compose_file"`
	ComposeService       string `yaml:"compose_service"`
	CaddyConfig          string `yaml:"caddy_config"`
	CaddyBinary          string `yaml:"caddy_binary"`
	CaddyContainerConfig string `yaml:"caddy_container_config"`
}
type Domains struct {
	Base   string `yaml:"base"`
	Scheme string `yaml:"scheme"`
}
type Policy struct {
	Groups         []string `yaml:"groups"`
	Authentication string   `yaml:"authentication"`
}
type Application struct {
	Enabled        bool   `yaml:"enabled"`
	Hostname       string `yaml:"hostname"`
	Upstream       string `yaml:"upstream"`
	Policy         string `yaml:"policy"`
	Strategy       string `yaml:"strategy"`
	ComposeService string `yaml:"compose_service"`
	ConfigPath     string `yaml:"config_path"`
	API            API    `yaml:"api"`
}
type API struct {
	Exposure     string `yaml:"exposure"`
	URL          string `yaml:"url"`
	KeySecretRef string `yaml:"key_secret_ref"`
}
type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	parsed, err := time.ParseDuration(value.Value)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}
func (d Duration) MarshalYAML() (interface{}, error) { return time.Duration(d).String(), nil }

type Recovery struct {
	Enabled         bool     `yaml:"enabled"`
	DefaultDuration Duration `yaml:"default_duration"`
	AllowedNetworks []string `yaml:"allowed_networks"`
}
type Monitoring struct {
	DriftChecks   bool     `yaml:"drift_checks"`
	CheckInterval Duration `yaml:"check_interval"`
}

func Default() Config {
	return Config{Version: 1, Installation: Installation{Name: "home-media", Timezone: "UTC"}, Identity: Identity{Provider: "authentik", Mode: "existing"}, Proxy: Proxy{Provider: "caddy", Mode: "existing", Network: "arrgate-proxy", BackendNetwork: "arrgate-backend", ManagedDir: "./arrgate-managed"}, Domains: Domains{Scheme: "https"}, Policies: map[string]Policy{}, Applications: map[string]Application{}, Recovery: Recovery{DefaultDuration: Duration(15 * time.Minute)}, Monitoring: Monitoring{DriftChecks: true, CheckInterval: Duration(15 * time.Minute)}}
}

func Parse(data []byte) (Config, error) {
	c := Default()
	if err := yaml.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("version: supported version is 1")
	}
	if c.Installation.Name == "" {
		return fmt.Errorf("installation.name: required")
	}
	if c.Identity.Provider != "authentik" && c.Identity.Provider != "authelia" && c.Identity.Provider != "oidcproxy" {
		return fmt.Errorf("identity.provider: unsupported provider %q", c.Identity.Provider)
	}
	if c.Identity.Mode != "new" && c.Identity.Mode != "existing" {
		return fmt.Errorf("identity.mode: must be new or existing")
	}
	if c.Identity.Mode == "existing" && c.Identity.BaseURL != "" {
		if _, err := validURL(c.Identity.BaseURL); err != nil {
			return fmt.Errorf("identity.base_url: %w", err)
		}
	}
	if c.Proxy.Provider != "caddy" && c.Proxy.Provider != "traefik" && c.Proxy.Provider != "nginx" && c.Proxy.Provider != "npm" {
		return fmt.Errorf("proxy.provider: unsupported provider %q", c.Proxy.Provider)
	}
	if c.Proxy.ComposeFile != "" && c.Proxy.ComposeService == "" {
		return fmt.Errorf("proxy.compose_service: required when proxy.compose_file is set")
	}
	if c.Domains.Scheme != "https" && c.Domains.Scheme != "http" {
		return fmt.Errorf("domains.scheme: must be http or https")
	}
	for i, cidr := range c.Recovery.AllowedNetworks {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("recovery.allowed_networks[%d]: invalid CIDR", i)
		}
	}
	for id, a := range c.Applications {
		if !a.Enabled {
			continue
		}
		if c.Identity.BaseURL == "" {
			return fmt.Errorf("identity.base_url: required when applications are enabled")
		}
		if c.Identity.Provider == "authelia" && c.Identity.ForwardAuthURL != "" {
			if _, err := validURL(c.Identity.ForwardAuthURL); err != nil {
				return fmt.Errorf("identity.forward_auth_url: %w", err)
			}
		}
		if c.Domains.Scheme != "https" {
			return fmt.Errorf("domains.scheme: HTTPS is required when applications are enabled")
		}
		if a.Hostname == "" || strings.Contains(a.Hostname, "/") {
			return fmt.Errorf("applications.%s.hostname: invalid hostname", id)
		}
		if _, err := validURL(a.Upstream); err != nil {
			return fmt.Errorf("applications.%s.upstream: %w", id, err)
		}
		if _, ok := c.Policies[a.Policy]; !ok {
			return fmt.Errorf("applications.%s.policy: unknown policy %q", id, a.Policy)
		}
		if a.API.Exposure == "" {
			return fmt.Errorf("applications.%s.api.exposure: required", id)
		}
		if a.API.Exposure != "internal" && a.API.Exposure != "native_auth" && a.API.Exposure != "public" {
			return fmt.Errorf("applications.%s.api.exposure: must be internal, native_auth, or public", id)
		}
		if a.Strategy != "" && a.Strategy != "external_auth" && a.Strategy != "forward_auth_plus_native" && a.Strategy != "native_auth" {
			return fmt.Errorf("applications.%s.strategy: unsupported strategy %q", id, a.Strategy)
		}
		if a.Strategy == "external_auth" {
			if profile, err := catalog.Get(id); err == nil && !profile.Capabilities.SupportsExternalAuth {
				return fmt.Errorf("applications.%s.strategy: %s does not support external authentication safely; use %q (%s)", id, id, profile.RecommendedStrategy, profile.Caveat)
			}
		}
		if a.Strategy == "external_auth" && a.API.Exposure != "internal" {
			return fmt.Errorf("applications.%s.api.exposure: external_auth requires internal API exposure", id)
		}
		if c.Proxy.ComposeFile != "" && a.ComposeService == "" {
			return fmt.Errorf("applications.%s.compose_service: required when proxy.compose_file is set", id)
		}
		if c.Proxy.ComposeFile != "" && (id == "sonarr" || id == "radarr" || id == "prowlarr") && a.Strategy == "external_auth" && a.ConfigPath == "" {
			return fmt.Errorf("applications.%s.config_path: required to safely configure Servarr external authentication", id)
		}
		if (a.API.URL == "") != (a.API.KeySecretRef == "") {
			return fmt.Errorf("applications.%s.api.url and api.key_secret_ref must be configured together", id)
		}
		if a.API.URL != "" {
			if _, err := validURL(a.API.URL); err != nil {
				return fmt.Errorf("applications.%s.api.url: %w", id, err)
			}
		}
	}
	for id, policy := range c.Policies {
		if policy.Authentication != "" && policy.Authentication != "none" && policy.Authentication != "password" && policy.Authentication != "two_factor" {
			return fmt.Errorf("policies.%s.authentication: must be none, password, or two_factor", id)
		}
		seen := map[string]bool{}
		for i, group := range policy.Groups {
			name := strings.TrimSpace(group)
			if name == "" {
				return fmt.Errorf("policies.%s.groups[%d]: group name is required", id, i)
			}
			if seen[name] {
				return fmt.Errorf("policies.%s.groups[%d]: duplicate group %q", id, i, name)
			}
			seen[name] = true
		}
	}
	return nil
}

func validURL(raw string) (*url.URL, error) {
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("must be an absolute URL")
	}
	return u, nil
}

func (c Config) Marshal() ([]byte, error) { return yaml.Marshal(c) }
