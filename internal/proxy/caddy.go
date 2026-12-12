package proxy

import (
	"context"
	"fmt"
	"net/url"
	"os/exec"
	"sort"
	"strings"

	"github.com/NolanCotter/ArrGate/internal/config"
)

type CaddyRunner interface {
	Run(context.Context, string, ...string) error
}
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, bin string, args ...string) error {
	return exec.CommandContext(ctx, bin, args...).Run()
}

// ValidateAndReload validates the managed Caddyfile before a graceful reload.
// Caller supplies the complete Caddy config path; ArrGate never overwrites it.
func ValidateAndReload(ctx context.Context, runner CaddyRunner, binary, configPath string) error {
	if binary == "" {
		return fmt.Errorf("caddy binary is required for validation and reload")
	}
	if err := runner.Run(ctx, binary, "validate", "--config", configPath, "--adapter", "caddyfile"); err != nil {
		return fmt.Errorf("caddy validation failed: %w", err)
	}
	if err := runner.Run(ctx, binary, "reload", "--config", configPath, "--adapter", "caddyfile"); err != nil {
		return fmt.Errorf("caddy reload failed: %w", err)
	}
	return nil
}

// CaddySnippet is a managed import. It removes client-supplied identity headers before forwarding.
func CaddySnippet(c config.Config) ([]byte, error) {
	if c.Proxy.Provider != "caddy" {
		return nil, fmt.Errorf("caddy snippet requested for %s", c.Proxy.Provider)
	}
	var names []string
	for name, app := range c.Applications {
		if app.Enabled {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("# ArrGate managed: do not edit; import this file from your Caddyfile\n")
	for _, name := range names {
		a := c.Applications[name]
		u, err := url.Parse(a.Upstream)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "\n%s {\n", a.Hostname)
		b.WriteString("  # Strip spoofable client identity headers before the authorization gateway.\n  request_header -X-Authentik-Username -X-Authentik-Groups -X-Forwarded-User -X-Forwarded-Email -Remote-User -Remote-Groups -Remote-Email -Remote-Name -X-Auth-Request-User -X-Auth-Request-Email -X-Auth-Request-Groups\n")
		switch c.Identity.Provider {
		case "authentik":
			fmt.Fprintf(&b, "  forward_auth %s {\n    uri /outpost.goauthentik.io/auth/caddy\n    copy_headers X-Authentik-Username X-Authentik-Groups X-Authentik-Email\n  }\n", c.Identity.BaseURL)
		case "authelia":
			endpoint := c.Identity.ForwardAuthURL
			if endpoint == "" {
				endpoint = "http://authelia:9091"
			}
			fmt.Fprintf(&b, "  forward_auth %s {\n    uri /api/authz/forward-auth\n    copy_headers Remote-User Remote-Groups Remote-Email Remote-Name\n  }\n", endpoint)
		case "oidcproxy":
			fmt.Fprintf(&b, "  forward_auth %s {\n    uri /oauth2/auth\n    copy_headers X-Auth-Request-User X-Auth-Request-Email X-Auth-Request-Groups\n  }\n", c.Identity.BaseURL)
		}
		fmt.Fprintf(&b, "  reverse_proxy %s\n}\n", u.Host)
	}
	return []byte(b.String()), nil
}
