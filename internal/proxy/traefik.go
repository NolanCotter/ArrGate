package proxy

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/NolanCotter/ArrGate/internal/config"
)

func TraefikDynamic(c config.Config) ([]byte, error) {
	if c.Proxy.Provider != "traefik" {
		return nil, fmt.Errorf("traefik configuration requested for %s", c.Proxy.Provider)
	}
	var names []string
	for name, app := range c.Applications {
		if app.Enabled {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("# ArrGate managed: configure Traefik's file provider to load this file\nhttp:\n  middlewares:\n")
	for _, name := range names {
		a := c.Applications[name]
		if _, err := url.Parse(a.Upstream); err != nil {
			return nil, err
		}
		prefix := "arrgate-" + name
		b.WriteString(fmt.Sprintf("    %s-strip:\n      headers:\n        customRequestHeaders:\n          X-Authentik-Username: ''\n          X-Authentik-Groups: ''\n          X-Forwarded-User: ''\n          X-Forwarded-Email: ''\n          Remote-User: ''\n          Remote-Groups: ''\n          Remote-Email: ''\n          Remote-Name: ''\n          X-Auth-Request-User: ''\n          X-Auth-Request-Email: ''\n          X-Auth-Request-Groups: ''\n", prefix))
		address, headers := traefikAuth(c)
		b.WriteString(fmt.Sprintf("    %s-auth:\n      forwardAuth:\n        address: '%s'\n        trustForwardHeader: false\n        authResponseHeaders:\n", prefix, address))
		for _, h := range headers {
			b.WriteString("          - '" + h + "'\n")
		}
		b.WriteString(fmt.Sprintf("    %s:\n      chain:\n        middlewares:\n          - %s-strip\n          - %s-auth\n", prefix, prefix, prefix))
	}
	b.WriteString("  routers:\n")
	for _, name := range names {
		a := c.Applications[name]
		prefix := "arrgate-" + name
		b.WriteString(fmt.Sprintf("    %s:\n      rule: 'Host(`%s`)'\n      entryPoints: ['websecure']\n      middlewares: ['%s']\n      service: '%s'\n      tls: {}\n", prefix, a.Hostname, prefix, prefix))
	}
	b.WriteString("  services:\n")
	for _, name := range names {
		a := c.Applications[name]
		prefix := "arrgate-" + name
		b.WriteString(fmt.Sprintf("    %s:\n      loadBalancer:\n        servers:\n          - url: '%s'\n", prefix, a.Upstream))
	}
	return []byte(b.String()), nil
}
func traefikAuth(c config.Config) (string, []string) {
	switch c.Identity.Provider {
	case "authentik":
		return strings.TrimSuffix(c.Identity.BaseURL, "/") + "/outpost.goauthentik.io/auth/traefik", []string{"X-Authentik-Username", "X-Authentik-Groups", "X-Authentik-Email"}
	case "authelia":
		endpoint := c.Identity.ForwardAuthURL
		if endpoint == "" {
			endpoint = "http://authelia:9091"
		}
		return strings.TrimSuffix(endpoint, "/") + "/api/authz/forward-auth", []string{"Remote-User", "Remote-Groups", "Remote-Email", "Remote-Name"}
	default:
		return strings.TrimSuffix(c.Identity.BaseURL, "/") + "/oauth2/auth", []string{"X-Auth-Request-User", "X-Auth-Request-Email", "X-Auth-Request-Groups"}
	}
}
func Generated(c config.Config) (string, []byte, error) {
	switch c.Proxy.Provider {
	case "caddy":
		b, e := CaddySnippet(c)
		return "arrgate.caddy", b, e
	case "traefik":
		b, e := TraefikDynamic(c)
		return "arrgate.traefik.yaml", b, e
	case "nginx":
		b, e := NginxServers(c)
		return "arrgate.nginx.conf", b, e
	case "npm":
		b, e := NPMHosts(c)
		return "arrgate.npm.json", b, e
	default:
		return "", nil, fmt.Errorf("managed generation for proxy %q is not implemented", c.Proxy.Provider)
	}
}
