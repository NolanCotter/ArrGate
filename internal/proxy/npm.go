package proxy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"

	"github.com/NolanCotter/ArrGate/internal/config"
)

// npmHost is one Nginx Proxy Manager "create proxy host" payload
// (POST /api/nginx/proxy-hosts). ArrGate generates these as an
// importable JSON array; applying them (admin token, certificate
// provisioning via NPM's Let's Encrypt flow, access-list auth) stays
// operator-side in NPM itself, which has no forward-auth concept
// compatible with ArrGate's identity stripping — see TODO.md.
type npmHost struct {
	DomainNames     []string `json:"domain_names"`
	ForwardScheme   string   `json:"forward_scheme"`
	ForwardHost     string   `json:"forward_host"`
	ForwardPort     int      `json:"forward_port"`
	AccessListID    int      `json:"access_list_id"`
	CertificateID   int      `json:"certificate_id"`
	SSLForced       bool     `json:"ssl_forced"`
	HSTSEnabled     bool     `json:"hsts_enabled"`
	HSTSSubdomains  bool     `json:"hsts_subdomains"`
	HTTP2Support    bool     `json:"http2_support"`
	BlockExploits   bool     `json:"block_exploits"`
	AllowWebsockets bool     `json:"allow_websocket_upstream"`
	Enabled         bool     `json:"enabled"`
	Locations       []any    `json:"locations"`
}

// NPMHosts renders one NPM proxy-host payload per enabled application,
// sorted by application name for deterministic output.
func NPMHosts(c config.Config) ([]byte, error) {
	if c.Proxy.Provider != "npm" {
		return nil, fmt.Errorf("npm configuration requested for %s", c.Proxy.Provider)
	}
	names := make([]string, 0, len(c.Applications))
	for name, app := range c.Applications {
		if app.Enabled {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	hosts := []npmHost{}
	for _, name := range names {
		a := c.Applications[name]
		u, err := url.Parse(a.Upstream)
		if err != nil {
			return nil, err
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("application %s: unsupported upstream scheme %q", name, u.Scheme)
		}
		port := 0
		if u.Port() != "" {
			port, err = strconv.Atoi(u.Port())
			if err != nil {
				return nil, err
			}
		} else if u.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
		hosts = append(hosts, npmHost{
			DomainNames:     []string{a.Hostname},
			ForwardScheme:   u.Scheme,
			ForwardHost:     u.Hostname(),
			ForwardPort:     port,
			AccessListID:    0,
			CertificateID:   0,
			SSLForced:       true,
			HSTSEnabled:     true,
			HSTSSubdomains:  true,
			HTTP2Support:    true,
			BlockExploits:   true,
			AllowWebsockets: true,
			Enabled:         true,
			Locations:       []any{},
		})
	}
	return json.MarshalIndent(hosts, "", "  ")
}
