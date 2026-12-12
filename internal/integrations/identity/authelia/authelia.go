// Package authelia renders ArrGate-managed Authelia configuration.
//
// Authelia is configured by files, not by a management API, so this
// adapter mirrors the Authentik client's safety posture in file form:
// generation is deterministic, policy drift is rendered explicitly,
// and validation runs Authelia's own `validate-config` before any
// operator reload/restart. ArrGate never edits the operator's main
// configuration.yml; the generated snippet is meant to be included or
// reviewed and merged by the operator.
package authelia

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/NolanCotter/ArrGate/internal/config"
	"gopkg.in/yaml.v3"
)

// Runner executes the Authelia binary (validate-config).
type Runner interface {
	Run(context.Context, string, ...string) error
}

type accessControl struct {
	DefaultPolicy string `yaml:"default_policy"`
	Rules         []rule `yaml:"rules"`
}

type rule struct {
	Domain  string   `yaml:"domain"`
	Policy  string   `yaml:"policy"`
	Subject []string `yaml:"subject,omitempty"`
}

// policyName maps ArrGate's authentication levels onto Authelia
// access-control policies.
func policyName(authentication string) (string, error) {
	switch authentication {
	case "", "password":
		return "one_factor", nil
	case "two_factor":
		return "two_factor", nil
	case "none":
		return "bypass", nil
	default:
		return "", fmt.Errorf("unsupported authentication level %q", authentication)
	}
}

// AccessControl renders the managed access_control block: default-deny
// plus one rule per enabled application, carrying the application's
// policy groups as Authelia subject restrictions.
func AccessControl(c config.Config) ([]byte, error) {
	if c.Identity.Provider != "authelia" {
		return nil, fmt.Errorf("authelia configuration requested for identity provider %s", c.Identity.Provider)
	}
	names := make([]string, 0, len(c.Applications))
	for name, app := range c.Applications {
		if app.Enabled {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	doc := accessControl{DefaultPolicy: "deny"}
	for _, name := range names {
		app := c.Applications[name]
		policy, ok := c.Policies[app.Policy]
		if !ok {
			return nil, fmt.Errorf("application %s references unknown policy %q", name, app.Policy)
		}
		name2, err := policyName(policy.Authentication)
		if err != nil {
			return nil, err
		}
		r := rule{Domain: app.Hostname, Policy: name2}
		for _, g := range policy.Groups {
			r.Subject = append(r.Subject, "group:"+g)
		}
		doc.Rules = append(doc.Rules, r)
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	header := "# ArrGate managed Authelia access control: merge into configuration.yml and restart Authelia\n"
	return []byte(header + string(out)), nil
}

// ValidateConfig runs `authelia validate-config` against a complete
// configuration file. Authelia reads its configuration at startup, so
// validation never reloads a running instance; the operator restarts
// Authelia after merging a generated snippet.
func ValidateConfig(ctx context.Context, runner Runner, binary, configPath string) error {
	if binary == "" {
		return fmt.Errorf("authelia binary is required for validation")
	}
	if strings.TrimSpace(configPath) == "" {
		return fmt.Errorf("authelia config path is required for validation")
	}
	if err := runner.Run(ctx, binary, "validate-config", "--config", configPath); err != nil {
		return fmt.Errorf("authelia validation failed: %w", err)
	}
	return nil
}
