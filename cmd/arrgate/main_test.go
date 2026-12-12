package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NolanCotter/ArrGate/internal/config"
	"github.com/NolanCotter/ArrGate/internal/transaction"
)

func TestApplyAndRollbackManagedCaddyArtifact(t *testing.T) {
	dir := t.TempDir()
	c := config.Default()
	c.Identity.Provider = "oidcproxy"
	c.Identity.BaseURL = "https://auth.example.test"
	c.Proxy.ManagedDir = filepath.Join(dir, "managed")
	c.Policies["admins"] = config.Policy{}
	c.Applications["sonarr"] = config.Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "admins", Strategy: "forward_auth_plus_native", API: config.API{Exposure: "internal"}}
	b, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "arrgate.yaml")
	if err := os.WriteFile(configPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	root := newRoot()
	root.SetArgs([]string{"--config", configPath, "--state-dir", stateDir, "apply", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(c.Proxy.ManagedDir, "arrgate.caddy")); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(stateDir, "transactions"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected journal plus backup directory, got %d entries", len(entries))
	}
	var id string
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) == ".json" {
			id = entry.Name()[:len(entry.Name())-5]
		}
	}
	root = newRoot()
	root.SetArgs([]string{"--state-dir", stateDir, "rollback", "--transaction", id, "--json"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(c.Proxy.ManagedDir, "arrgate.caddy")); !os.IsNotExist(err) {
		t.Fatalf("managed artifact remained after rollback: %v", err)
	}
}

func TestApplyRejectsMissingAuthentikSecretAndRollsBackArtifact(t *testing.T) {
	dir := t.TempDir()
	c := config.Default()
	c.Identity.BaseURL = "https://auth.example.test"
	c.Identity.Authentik = config.Authentik{AuthenticationFlow: "a", AuthorizationFlow: "b", InvalidationFlow: "c"}
	c.Proxy.ManagedDir = filepath.Join(dir, "managed")
	c.Policies["admins"] = config.Policy{}
	c.Applications["sonarr"] = config.Application{Enabled: true, Hostname: "sonarr.example.test", Upstream: "http://sonarr:8989", Policy: "admins", Strategy: "external_auth", API: config.API{Exposure: "internal"}}
	b, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "arrgate.yaml")
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	root := newRoot()
	root.SetArgs([]string{"--config", p, "--state-dir", filepath.Join(dir, "state"), "apply"})
	if err := root.Execute(); err == nil {
		t.Fatal("expected missing secret error")
	}
	if _, err := os.Stat(filepath.Join(c.Proxy.ManagedDir, "arrgate.caddy")); !os.IsNotExist(err) {
		t.Fatalf("artifact persisted after rejected apply: %v", err)
	}
}

func TestPreflightWithoutExternalAuthDoesNotRequireDocker(t *testing.T) {
	dir := t.TempDir()
	c := config.Default()
	c.Identity.Provider = "oidcproxy"
	c.Identity.BaseURL = "https://auth.example.test"
	b, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "arrgate.yaml")
	if err := os.WriteFile(configPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	root := newRoot()
	root.SetArgs([]string{"--config", configPath, "--state-dir", filepath.Join(dir, "state"), "preflight", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
}

func TestConfigValidateAndTransactionListCommands(t *testing.T) {
	dir := t.TempDir()
	c := config.Default()
	c.Identity.Provider = "oidcproxy"
	c.Identity.BaseURL = "https://auth.example.test"
	b, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "arrgate.yaml")
	if err := os.WriteFile(configPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	root := newRoot()
	root.SetArgs([]string{"--config", configPath, "--state-dir", stateDir, "config", "validate", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	root = newRoot()
	root.SetArgs([]string{"--state-dir", stateDir, "transactions", "list", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
}

func TestAuthentikExternalResourcesPreserveJournalOrder(t *testing.T) {
	journal := transaction.Journal{External: []transaction.ExternalAction{
		{Kind: "authentik_group", ID: "media-users", Created: true},
		{Kind: "authentik_policy", ID: "p-1", Created: true},
		{Kind: "authentik_proxy_provider", ID: "9", Created: true},
		{Kind: "authentik_application", ID: "arrgate-sonarr", Created: true},
		{Kind: "authentik_outpost", ID: "op-1", Created: true},
	}}
	resources, err := authentikExternalResources(journal)
	if err != nil {
		t.Fatal(err)
	}
	if len(resources) != 4 {
		t.Fatalf("expected four records, got %#v", resources)
	}
	if resources[0].GroupName != "media-users" || resources[1].PolicyPK != "p-1" {
		t.Fatalf("group/policy order: %#v", resources)
	}
	if resources[2].Provider.PK != 9 || resources[2].ApplicationSlug != "arrgate-sonarr" {
		t.Fatalf("provider/application pairing: %#v", resources[2])
	}
	if !resources[3].OutpostCreated || resources[3].OutpostPK != "op-1" {
		t.Fatalf("outpost record must be last so reverse deletion removes it first: %#v", resources)
	}
}

func TestAuthentikExternalResourcesRejectsDanglingProvider(t *testing.T) {
	journal := transaction.Journal{External: []transaction.ExternalAction{{Kind: "authentik_proxy_provider", ID: "9", Created: true}}}
	if _, err := authentikExternalResources(journal); err == nil {
		t.Fatal("expected incomplete journal error")
	}
	if _, err := authentikExternalResources(transaction.Journal{External: []transaction.ExternalAction{{Kind: "authentik_proxy_provider", ID: "not-a-number"}}}); err == nil {
		t.Fatal("expected invalid provider ID error")
	}
}
