package proxy

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/NolanCotter/ArrGate/internal/config"
)

// ValidateAndReloadNginx runs `nginx -t` on the full config and only
// then signals a reload. The config path is operator-supplied; ArrGate
// never manufactures nginx's main configuration.
func ValidateAndReloadNginx(ctx context.Context, runner CaddyRunner, binary, configPath string) error {
	if binary == "" {
		return fmt.Errorf("nginx binary is required for validation and reload")
	}
	if err := runner.Run(ctx, binary, "-t", "-c", configPath); err != nil {
		return fmt.Errorf("nginx validation failed: %w", err)
	}
	if err := runner.Run(ctx, binary, "-s", "reload", "-c", configPath); err != nil {
		return fmt.Errorf("nginx reload failed: %w", err)
	}
	return nil
}

type nginxAuthHeader struct {
	header   string
	variable string
}

// nginxAuth returns the forward-auth endpoint and the identity headers
// to copy from the auth subrequest, mirroring traefikAuth.
func nginxAuth(c config.Config) (string, []nginxAuthHeader) {
	switch c.Identity.Provider {
	case "authentik":
		return strings.TrimSuffix(c.Identity.BaseURL, "/") + "/outpost.goauthentik.io/auth/nginx",
			[]nginxAuthHeader{
				{"X-Authentik-Username", "$arrgate_authentik_username"},
				{"X-Authentik-Groups", "$arrgate_authentik_groups"},
				{"X-Authentik-Email", "$arrgate_authentik_email"},
			}
	case "authelia":
		endpoint := c.Identity.ForwardAuthURL
		if endpoint == "" {
			endpoint = "http://authelia:9091"
		}
		return strings.TrimSuffix(endpoint, "/") + "/api/authz/forward-auth",
			[]nginxAuthHeader{
				{"Remote-User", "$arrgate_remote_user"},
				{"Remote-Groups", "$arrgate_remote_groups"},
				{"Remote-Email", "$arrgate_remote_email"},
				{"Remote-Name", "$arrgate_remote_name"},
			}
	default:
		return strings.TrimSuffix(c.Identity.BaseURL, "/") + "/oauth2/auth",
			[]nginxAuthHeader{
				{"X-Auth-Request-User", "$arrgate_auth_request_user"},
				{"X-Auth-Request-Email", "$arrgate_auth_request_email"},
				{"X-Auth-Request-Groups", "$arrgate_auth_request_groups"},
			}
	}
}

// NginxServers renders managed nginx server blocks, one per enabled
// application. TLS certificates are expected at
// /etc/nginx/ssl/<hostname>.crt|.key (the managed convention; adjust
// the paths here if your deployment differs). Client-supplied identity
// headers are never forwarded: proxy_set_header values come only from
// the auth subrequest variables.
func NginxServers(c config.Config) ([]byte, error) {
	if c.Proxy.Provider != "nginx" {
		return nil, fmt.Errorf("nginx configuration requested for %s", c.Proxy.Provider)
	}
	var names []string
	for name, app := range c.Applications {
		if app.Enabled {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	endpoint, headers := nginxAuth(c)
	var b strings.Builder
	b.WriteString("# ArrGate managed: do not edit; include this file from your nginx http block\n")
	for _, name := range names {
		a := c.Applications[name]
		u, err := url.Parse(a.Upstream)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "\nserver {\n  listen 443 ssl http2;\n  server_name %s;\n\n  ssl_certificate /etc/nginx/ssl/%s.crt;\n  ssl_certificate_key /etc/nginx/ssl/%s.key;\n", a.Hostname, a.Hostname, a.Hostname)
		b.WriteString("\n  location = /arrgate-auth {\n    internal;\n")
		fmt.Fprintf(&b, "    proxy_pass %s;\n", endpoint)
		b.WriteString("    proxy_pass_request_body off;\n    proxy_set_header Content-Length \"\";\n    proxy_set_header X-Original-URL $scheme://$http_host$request_uri;\n    proxy_set_header X-Original-Method $request_method;\n  }\n")
		b.WriteString("\n  location / {\n    auth_request /arrgate-auth;\n")
		for _, h := range headers {
			fmt.Fprintf(&b, "    auth_request_set %s $upstream_http_%s;\n", h.variable, strings.ToLower(strings.ReplaceAll(h.header, "-", "_")))
		}
		for _, h := range headers {
			fmt.Fprintf(&b, "    proxy_set_header %s %s;\n", h.header, h.variable)
		}
		fmt.Fprintf(&b, "    proxy_set_header Host $http_host;\n    proxy_set_header X-Forwarded-Host $http_host;\n    proxy_set_header X-Forwarded-Proto $scheme;\n    proxy_pass %s;\n  }\n}\n", u.Scheme+"://"+u.Host)
	}
	return []byte(b.String()), nil
}
