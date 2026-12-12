package proxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/NolanCotter/ArrGate/internal/config"
)

func TestNPMHostsPayloads(t *testing.T) {
	c := config.Default()
	c.Proxy.Provider = "npm"
	c.Applications["sonarr"] = config.Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989"}
	c.Applications["secure"] = config.Application{Enabled: true, Hostname: "secure.example.test", Upstream: "https://backend.internal"}
	c.Applications["off"] = config.Application{Enabled: false, Hostname: "off.example.test", Upstream: "http://off:9000"}

	b, err := NPMHosts(c)
	if err != nil {
		t.Fatal(err)
	}
	var hosts []map[string]any
	if err := json.Unmarshal(b, &hosts); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, b)
	}
	if len(hosts) != 2 {
		t.Fatalf("expected 2 hosts, got %#v", hosts)
	}
	byDomain := map[string]map[string]any{}
	for _, h := range hosts {
		byDomain[h["domain_names"].([]any)[0].(string)] = h
	}
	sonarr := byDomain["sonarr.example.test"]
	if sonarr == nil || sonarr["forward_host"] != "sonarr" || sonarr["forward_port"].(float64) != 8989 || sonarr["forward_scheme"] != "http" {
		t.Fatalf("sonarr payload=%#v", sonarr)
	}
	secure := byDomain["secure.example.test"]
	if secure == nil || secure["forward_port"].(float64) != 443 || secure["ssl_forced"] != true {
		t.Fatalf("secure payload (default https port)=%#v", secure)
	}
	if _, ok := byDomain["off.example.test"]; ok {
		t.Fatal("disabled application rendered")
	}
	// Deterministic: secure sorts before sonarr.
	s := string(b)
	if strings.Index(s, "secure.example.test") > strings.Index(s, "sonarr.example.test") {
		t.Fatalf("hosts not sorted:\n%s", s)
	}
}

func TestNPMGeneratedRoutingAndGuard(t *testing.T) {
	c := config.Default()
	c.Proxy.Provider = "npm"
	name, _, err := Generated(c)
	if err != nil || name != "arrgate.npm.json" {
		t.Fatalf("name=%q err=%v", name, err)
	}
	c.Proxy.Provider = "caddy"
	if _, err := NPMHosts(c); err == nil {
		t.Fatal("expected provider guard error")
	}
	c.Proxy.Provider = "npm"
	c.Applications["bad"] = config.Application{Enabled: true, Hostname: "bad.example.test", Upstream: "ftp://backend:21"}
	if _, err := NPMHosts(c); err == nil {
		t.Fatal("expected unsupported scheme error")
	}
}
