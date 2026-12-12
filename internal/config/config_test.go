package config

import (
	"strings"
	"testing"
)

func TestValidateRejectsUnsafeConfig(t *testing.T) {
	c := Default()
	c.Identity.BaseURL = "https://auth.example.test"
	c.Applications["sonarr"] = Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "missing", API: API{Exposure: "internal"}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected unknown policy failure")
	}
}

func TestValidateRequiresIdentityAndHTTPSForApps(t *testing.T) {
	c := Default()
	c.Policies["admins"] = Policy{}
	c.Applications["sonarr"] = Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "admins", API: API{Exposure: "internal"}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected identity URL failure")
	}
	c.Identity.BaseURL = "https://auth.example.test"
	c.Domains.Scheme = "http"
	if err := c.Validate(); err == nil {
		t.Fatal("expected HTTPS failure")
	}
}

func TestParseDuration(t *testing.T) {
	c, err := Parse([]byte("version: 1\ninstallation: {name: test}\nidentity: {provider: authentik, mode: existing}\nproxy: {provider: caddy}\ndomains: {scheme: https}\nrecovery: {default_duration: 15m}\nmonitoring: {check_interval: 15m}\n"))
	if err != nil || c.Recovery.DefaultDuration == 0 {
		t.Fatalf("parse: %v, %#v", err, c)
	}
}

func TestValidateRejectsUnknownSecurityEnums(t *testing.T) {
	c := Default()
	c.Identity.BaseURL = "https://auth.example.test"
	c.Policies["admins"] = Policy{Authentication: "magic"}
	c.Applications["sonarr"] = Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "admins", Strategy: "bad", API: API{Exposure: "internal"}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected strategy or policy validation failure")
	}
}

func TestValidateRejectsBlankAndDuplicatePolicyGroups(t *testing.T) {
	c := Default()
	c.Identity.BaseURL = "https://auth.example.test"
	c.Policies["admins"] = Policy{Groups: []string{" "}}
	c.Applications["sonarr"] = Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "admins", API: API{Exposure: "internal"}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected blank group failure")
	}
	c.Policies["admins"] = Policy{Groups: []string{"media-users", "media-users"}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected duplicate group failure")
	}
	c.Policies["admins"] = Policy{Groups: []string{"media-users", "media-admins"}}
	if err := c.Validate(); err != nil {
		t.Fatalf("distinct groups should validate: %v", err)
	}
}

func TestValidateRefusesExternalAuthForAppsWithoutSupport(t *testing.T) {
	c := Default()
	c.Identity.BaseURL = "https://auth.example.test"
	c.Policies["admins"] = Policy{}
	c.Applications["jellyfin"] = Application{Enabled: true, Hostname: "jellyfin.example.test", Upstream: "http://jellyfin:8096", Policy: "admins", Strategy: "external_auth", API: API{Exposure: "internal"}}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "does not support external authentication") {
		t.Fatalf("expected capability refusal, got %v", err)
	}
	c.Applications["jellyfin"] = Application{Enabled: true, Hostname: "jellyfin.example.test", Upstream: "http://jellyfin:8096", Policy: "admins", Strategy: "native_auth", API: API{Exposure: "internal"}}
	if err := c.Validate(); err != nil {
		t.Fatalf("native_auth should validate: %v", err)
	}
	c.Applications["sonarr"] = Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "admins", Strategy: "external_auth", API: API{Exposure: "internal"}}
	if err := c.Validate(); err != nil {
		t.Fatalf("servarr external_auth should validate: %v", err)
	}
}
