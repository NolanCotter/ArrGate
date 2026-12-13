package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/NolanCotter/ArrGate/internal/app"
	"github.com/NolanCotter/ArrGate/internal/audit"
	"github.com/NolanCotter/ArrGate/internal/backup"
	"github.com/NolanCotter/ArrGate/internal/compose"
	"github.com/NolanCotter/ArrGate/internal/config"
	"github.com/NolanCotter/ArrGate/internal/discovery"
	"github.com/NolanCotter/ArrGate/internal/integrations/applications/catalog"
	"github.com/NolanCotter/ArrGate/internal/integrations/applications/native"
	"github.com/NolanCotter/ArrGate/internal/integrations/applications/servarr"
	"github.com/NolanCotter/ArrGate/internal/integrations/identity/authentik"
	"github.com/NolanCotter/ArrGate/internal/networking"
	"github.com/NolanCotter/ArrGate/internal/proxy"
	"github.com/NolanCotter/ArrGate/internal/recovery"
	"github.com/NolanCotter/ArrGate/internal/secrets"
	"github.com/NolanCotter/ArrGate/internal/state"
	"github.com/NolanCotter/ArrGate/internal/support"
	"github.com/NolanCotter/ArrGate/internal/transaction"
	"github.com/NolanCotter/ArrGate/internal/tui"
	"github.com/NolanCotter/ArrGate/internal/validation"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type options struct {
	configPath, stateDir                                    string
	json, noColor, verbose, nonInteractive, dryRun, approve bool
}

type composeChange struct {
	path, directory string
	contents        []byte
	result          compose.Result
}

type servarrChange struct {
	id      string
	path    string
	content []byte
}

func main() {
	root := newRoot()
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "arrgate:", err)
		os.Exit(1)
	}
}
func newRoot() *cobra.Command {
	var o options
	root := &cobra.Command{Use: "arrgate", Short: "SSO deployment and security manager for self-hosted media stacks", SilenceUsage: true, RunE: func(cmd *cobra.Command, args []string) error {
		r, err := discovery.Scan(cmd.Context())
		if err != nil {
			return err
		}
		_, err = tea.NewProgram(tui.NewDashboard(r)).Run()
		return err
	}}
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		if cmd.Name() == "version" {
			return nil
		}
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		logger, closeLog, err := audit.Logger(s, o.verbose)
		if err != nil {
			return err
		}
		defer closeLog()
		logger.Info("command started", "command", cmd.CommandPath(), "non_interactive", o.nonInteractive, "dry_run", o.dryRun)
		return nil
	}
	flags := root.PersistentFlags()
	flags.StringVar(&o.configPath, "config", "arrgate.yaml", "configuration file")
	flags.StringVar(&o.stateDir, "state-dir", ".arrgate", "state directory")
	flags.BoolVar(&o.json, "json", false, "emit JSON")
	flags.BoolVar(&o.noColor, "no-color", false, "disable colour")
	flags.BoolVar(&o.verbose, "verbose", false, "verbose logs")
	flags.BoolVar(&o.nonInteractive, "non-interactive", false, "do not prompt")
	flags.BoolVar(&o.dryRun, "dry-run", false, "plan without mutating")
	flags.BoolVar(&o.approve, "approve", false, "acknowledge and apply reviewed changes in non-interactive mode")
	root.AddCommand(initCmd(&o), configCmd(&o), discoverCmd(&o), importCmd(&o), planCmd(&o), preflightCmd(&o), applyCmd(&o), statusCmd(&o), doctorCmd(&o), verifyCmd(&o), applicationsCmd(&o), policiesCmd(&o), logsCmd(&o), eventsCmd(&o), backupCmd(&o), transactionsCmd(&o), rollbackCmd(&o), recoveryCmd(&o), secretsCmd(&o), rotateCmd(&o), exportCmd(&o), versionCmd())
	for _, name := range []string{"repair", "restore", "uninstall", "update"} {
		root.AddCommand(unsupportedCmd(name))
	}
	return root
}
func initCmd(o *options) *cobra.Command {
	var wizardMode bool
	cmd := &cobra.Command{Use: "init", Short: "write a validated starter configuration", RunE: func(cmd *cobra.Command, args []string) error {
		if _, err := os.Stat(o.configPath); err == nil {
			return fmt.Errorf("%s already exists", o.configPath)
		}
		c := config.Default()
		imported := 0
		if wizardMode && !o.nonInteractive && !o.json {
			model, err := tea.NewProgram(tui.NewWizard(c)).Run()
			if err != nil {
				return err
			}
			w, ok := model.(tui.Wizard)
			if !ok || w.Done() == nil || w.Done().Cancelled {
				return fmt.Errorf("wizard cancelled; no configuration written")
			}
			c = w.Done().Config
			if path := w.Done().ImportPath; path != "" {
				seed, err := loadConfig(path)
				if err != nil {
					return fmt.Errorf("import %s: %w", path, err)
				}
				for name, policy := range seed.Policies {
					if _, exists := c.Policies[name]; !exists {
						c.Policies[name] = policy
					}
				}
				for name, application := range seed.Applications {
					if _, exists := c.Applications[name]; !exists {
						c.Applications[name] = application
						imported++
					}
				}
			}
		}
		b, err := c.Marshal()
		if err != nil {
			return err
		}
		if err := os.WriteFile(o.configPath, b, 0600); err != nil {
			return err
		}
		result := map[string]any{"created": o.configPath}
		if imported > 0 {
			result["imported_applications"] = imported
			result["warning"] = "Imported applications are disabled drafts; set real domains and identity URLs, then review and enable each one explicitly."
		}
		if wizardMode && (o.nonInteractive || o.json) {
			result["wizard"] = "skipped (non-interactive); wrote defaults"
		}
		return emit(o, result)
	}}
	cmd.Flags().BoolVar(&wizardMode, "wizard", false, "guided setup (falls back to defaults with --non-interactive or --json)")
	return cmd
}
func configCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "inspect and validate ArrGate configuration"}
	cmd.AddCommand(&cobra.Command{Use: "validate", Short: "validate configuration and generate its managed proxy artifact", RunE: func(cmd *cobra.Command, _ []string) error {
		c, err := loadConfig(o.configPath)
		if err != nil {
			return err
		}
		name, _, err := proxy.Generated(c)
		if err != nil {
			return err
		}
		return emit(o, validation.CheckResult{Name: "configuration", Status: "passed", Severity: "info", Detail: "configuration and managed proxy artifact are valid", Remediation: "", Target: filepath.Join(c.Proxy.ManagedDir, name)})
	}}, &cobra.Command{Use: "render", Short: "render the normalized configuration without loading secret values", RunE: func(cmd *cobra.Command, _ []string) error {
		c, err := loadConfig(o.configPath)
		if err != nil {
			return err
		}
		if o.json {
			return emit(o, c)
		}
		b, err := c.Marshal()
		if err != nil {
			return err
		}
		_, err = cmd.OutOrStdout().Write(b)
		return err
	}})
	return cmd
}
func discoverCmd(o *options) *cobra.Command {
	return &cobra.Command{Use: "discover", Short: "discover Docker media applications", RunE: func(cmd *cobra.Command, args []string) error {
		r, err := discovery.Scan(cmd.Context())
		if err != nil {
			return err
		}
		return emit(o, r)
	}}
}
func importCmd(o *options) *cobra.Command {
	var output string
	cmd := &cobra.Command{Use: "import", Short: "create a disabled draft configuration from discovered Docker applications", RunE: func(cmd *cobra.Command, args []string) error {
		if _, err := os.Stat(output); err == nil {
			return fmt.Errorf("%s already exists", output)
		}
		r, err := discovery.Scan(cmd.Context())
		if err != nil {
			return err
		}
		c := config.Default()
		c.Policies["media_admins"] = config.Policy{Authentication: "two_factor"}
		for _, found := range r.Applications {
			port, ok := importedPort(found.Ports)
			if !ok {
				continue
			}
			c.Applications[found.ID] = config.Application{Enabled: false, Hostname: found.ID + ".example.invalid", Upstream: "http://" + found.Name + ":" + port, Policy: "media_admins", Strategy: "forward_auth_plus_native", ComposeService: found.Name, ConfigPath: found.ConfigPath, API: config.API{Exposure: "internal"}}
		}
		b, err := c.Marshal()
		if err != nil {
			return err
		}
		if err := os.WriteFile(output, b, 0600); err != nil {
			return err
		}
		return emit(o, map[string]any{"created": output, "applications": len(c.Applications), "warning": "All imported applications are disabled. Set a real domain and identity URL, then review and enable each application explicitly."})
	}}
	cmd.Flags().StringVar(&output, "output", "arrgate.import.yaml", "new draft configuration path")
	return cmd
}
func importedPort(ports []string) (string, bool) {
	for _, raw := range ports {
		candidate := raw
		if i := strings.LastIndex(candidate, "->"); i >= 0 {
			candidate = candidate[i+2:]
		}
		if _, err := strconv.ParseUint(candidate, 10, 16); err == nil {
			return candidate, true
		}
	}
	return "", false
}
func planCmd(o *options) *cobra.Command {
	return &cobra.Command{Use: "plan", Short: "validate configuration and show managed changes", RunE: func(cmd *cobra.Command, args []string) error {
		c, err := loadConfig(o.configPath)
		if err != nil {
			return err
		}
		p, err := makePlan(c)
		if err != nil {
			return err
		}
		if report, scanErr := discovery.Scan(cmd.Context()); scanErr == nil {
			p["network_isolation"] = networking.PlanIsolation(c, report)
		} else {
			p["network_isolation"] = map[string]string{"status": "not assessed", "reason": scanErr.Error()}
		}
		return emit(o, p)
	}}
}
func preflightCmd(o *options) *cobra.Command {
	return &cobra.Command{Use: "preflight", Short: "prove configuration and backend isolation are safe for apply", RunE: func(cmd *cobra.Command, args []string) error {
		c, err := loadConfig(o.configPath)
		if err != nil {
			return err
		}
		checks, err := externalAuthPreflight(cmd, c)
		if err != nil {
			checks = append(checks, validation.CheckResult{Name: "external authentication isolation", Status: "failed", Severity: "critical", Detail: err.Error(), Remediation: "configure proxy.compose_file or make the Docker Engine API available for isolation verification"})
		}
		checks = append([]validation.CheckResult{{Name: "configuration validation", Status: "passed", Severity: "info", Detail: "configuration parsed successfully"}}, checks...)
		if emitErr := emit(o, checks); emitErr != nil {
			return emitErr
		}
		return err
	}}
}
func applyCmd(o *options) *cobra.Command {
	return &cobra.Command{Use: "apply", Short: "apply validated, managed proxy artifacts", RunE: func(cmd *cobra.Command, args []string) error {
		c, err := loadConfig(o.configPath)
		if err != nil {
			return err
		}
		if o.nonInteractive && !o.approve {
			return errors.New("--non-interactive requires --approve for a live apply")
		}
		p, err := makePlan(c)
		if err != nil {
			return err
		}
		change, err := composeCandidate(c, o.configPath)
		if err != nil {
			return err
		}
		if change != nil {
			p["compose"] = change.result
		}
		servarr, err := servarrCandidates(c, o.configPath)
		if err != nil {
			return err
		}
		if len(servarr) > 0 {
			p["servarr"] = servarrPlan(servarr)
		}
		if o.dryRun {
			return emit(o, p)
		}
		if c.Proxy.Provider != "caddy" && c.Proxy.Provider != "traefik" {
			return fmt.Errorf("live apply for proxy %q is not implemented; use plan and a tested adapter", c.Proxy.Provider)
		}
		if _, err := externalAuthPreflight(cmd, c); err != nil {
			return err
		}
		if change != nil {
			if err := compose.ValidateBytes(cmd.Context(), compose.ExecRunner{}, change.directory, change.contents); err != nil {
				return err
			}
		}
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		tx, err := transaction.Begin(s)
		if err != nil {
			return err
		}
		fileName, snippet, err := proxy.Generated(c)
		if err != nil {
			_ = tx.Fail(err)
			return err
		}
		target := filepath.Join(c.Proxy.ManagedDir, fileName)
		if err = tx.ReplaceFile(target, snippet, 0640); err != nil {
			_ = tx.Fail(err)
			return err
		}
		if change != nil {
			if err = tx.ReplaceFile(change.path, change.contents, composeFileMode(change.path)); err != nil {
				_ = tx.Fail(err)
				return err
			}
		}
		for _, update := range servarr {
			if err = tx.ReplaceFile(update.path, update.content, composeFileMode(update.path)); err != nil {
				_ = tx.Fail(err)
				return err
			}
		}
		if change != nil && c.Proxy.Provider == "caddy" {
			if err = compose.ValidateCaddy(cmd.Context(), compose.ExecRunner{}, change.directory, change.path, c.Proxy.ComposeService, c.Proxy.CaddyContainerConfig); err != nil {
				rollbackFailedApply(cmd, tx, change, c, o.configPath)
				return err
			}
		}
		if err = reloadCaddy(cmd, c, o.configPath); err != nil {
			rollbackFailedApply(cmd, tx, change, c, o.configPath)
			return err
		}
		created, err := applyAuthentik(cmd, c, tx)
		if err != nil {
			cleanupAuthentik(cmd, c, created)
			rollbackFailedApply(cmd, tx, change, c, o.configPath)
			return err
		}
		if change != nil {
			if err = tx.RecordReconciliation(transaction.Reconciliation{Driver: "docker_compose", Directory: change.directory, ComposeFile: change.path, Services: change.result.ChangedServices}); err != nil {
				cleanupAuthentik(cmd, c, created)
				rollbackFailedApply(cmd, tx, change, c, o.configPath)
				return err
			}
			if err = compose.Reconcile(cmd.Context(), compose.ExecRunner{}, change.directory, change.path, change.result.ChangedServices); err != nil {
				cleanupAuthentik(cmd, c, created)
				rollbackFailedApply(cmd, tx, change, c, o.configPath)
				return err
			}
		}
		if err := verifyApplicationReadiness(cmd, c); err != nil {
			cleanupAuthentik(cmd, c, created)
			rollbackFailedApply(cmd, tx, change, c, o.configPath)
			return err
		}
		if err = tx.Commit(); err != nil {
			cleanupAuthentik(cmd, c, created)
			rollbackFailedApply(cmd, tx, change, c, o.configPath)
			return err
		}
		files := []string{target}
		if change != nil {
			files = append(files, change.path)
		}
		for _, update := range servarr {
			files = append(files, update.path)
		}
		return emit(o, map[string]any{"transaction": tx.Journal.ID, "status": "committed", "files": files, "authentik_resources_created": len(created), "compose": composeResult(change), "warning": "Caddy must import the managed artifact. When Compose is configured, only the changed proxy and application services are recreated."})
	}}
}
func externalAuthPreflight(cmd *cobra.Command, c config.Config) ([]validation.CheckResult, error) {
	hasExternalAuth := false
	for _, application := range c.Applications {
		hasExternalAuth = hasExternalAuth || (application.Enabled && application.Strategy == "external_auth")
	}
	if !hasExternalAuth {
		return []validation.CheckResult{{Name: "external authentication isolation", Status: "passed", Severity: "info", Detail: "no enabled application uses external_auth"}}, nil
	}
	if c.Proxy.ComposeFile != "" {
		return []validation.CheckResult{{Name: "external authentication isolation", Status: "passed", Severity: "info", Detail: "transactional Compose mutation will remove protected published ports before reconciliation"}}, nil
	}
	report, err := discovery.Scan(cmd.Context())
	if err != nil {
		return nil, fmt.Errorf("cannot verify external-auth backend isolation: %w", err)
	}
	plan := networking.PlanIsolation(c, report)
	checks := make([]validation.CheckResult, 0, len(plan.Applications))
	for _, application := range plan.Applications {
		if application.SafeForExternalAuth {
			checks = append(checks, validation.CheckResult{Name: application.ID + " backend isolation", Status: "passed", Severity: "info", Detail: application.Action})
			continue
		}
		checks = append(checks, validation.CheckResult{Name: application.ID + " backend isolation", Status: "failed", Severity: "critical", Detail: application.Action, Remediation: "remove published backend ports with proxy.compose_file or your reviewed Compose stack"})
	}
	if len(plan.Blocking) > 0 {
		return checks, fmt.Errorf("external authentication is blocked: %s", strings.Join(plan.Blocking, "; "))
	}
	return checks, nil
}

func composeCandidate(c config.Config, configPath string) (*composeChange, error) {
	if c.Proxy.ComposeFile == "" {
		return nil, nil
	}
	path := c.Proxy.ComposeFile
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(configPath), path)
	}
	input, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Docker Compose file: %w", err)
	}
	protected := make([]string, 0, len(c.Applications))
	for _, application := range c.Applications {
		if application.Enabled {
			protected = append(protected, application.ComposeService)
		}
	}
	contents, result, err := compose.Mutate(input, compose.Mutation{ProxyService: c.Proxy.ComposeService, ProtectedServices: protected, ProxyNetwork: c.Proxy.Network, BackendNetwork: c.Proxy.BackendNetwork, RemovePublishedPorts: true})
	if err != nil {
		return nil, err
	}
	return &composeChange{path: path, directory: filepath.Dir(path), contents: contents, result: result}, nil
}

func servarrCandidates(c config.Config, configPath string) ([]servarrChange, error) {
	var changes []servarrChange
	for id, application := range c.Applications {
		if !application.Enabled || application.Strategy != "external_auth" || !servarr.Supports(id) || application.ConfigPath == "" {
			continue
		}
		path := application.ConfigPath
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(configPath), path)
		}
		update, err := servarr.StageExternalAuthentication(path)
		if err != nil {
			return nil, fmt.Errorf("configure %s: %w", id, err)
		}
		changes = append(changes, servarrChange{id: id, path: path, content: update.Updated})
	}
	return changes, nil
}

func servarrPlan(changes []servarrChange) []map[string]string {
	plan := make([]map[string]string, 0, len(changes))
	for _, change := range changes {
		plan = append(plan, map[string]string{"application": change.id, "config": change.path, "authentication_method": "External"})
	}
	return plan
}

func verifyApplicationReadiness(cmd *cobra.Command, c config.Config) error {
	for id, application := range c.Applications {
		if !application.Enabled || application.API.URL == "" {
			continue
		}
		if !servarr.Supports(id) && !native.Supports(id) {
			continue
		}
		key, err := secrets.Get(application.API.KeySecretRef)
		if err != nil {
			return fmt.Errorf("load %s API key: %w", id, err)
		}
		if servarr.Supports(id) {
			if err := servarr.CheckReady(cmd.Context(), nil, application.API.URL, key); err != nil {
				return fmt.Errorf("verify %s readiness: %w", id, err)
			}
			continue
		}
		if err := native.CheckReady(cmd.Context(), nil, id, application.API.URL, key); err != nil {
			return fmt.Errorf("verify %s readiness: %w", id, err)
		}
	}
	return nil
}

func composeFileMode(path string) os.FileMode {
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() == 0 {
		return 0640
	}
	return info.Mode().Perm()
}

func rollbackFailedApply(cmd *cobra.Command, tx *transaction.Transaction, change *composeChange, c config.Config, configPath string) {
	_ = tx.Fail(errors.New("apply failed; restoring managed files"))
	_ = reloadCaddy(cmd, c, configPath)
	if change != nil {
		_ = compose.Reconcile(cmd.Context(), compose.ExecRunner{}, change.directory, change.path, change.result.ChangedServices)
	}
}

func reloadCaddy(cmd *cobra.Command, c config.Config, configPath string) error {
	if c.Proxy.Provider != "caddy" || c.Proxy.CaddyConfig == "" {
		return nil
	}
	path := c.Proxy.CaddyConfig
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(configPath), path)
	}
	binary := c.Proxy.CaddyBinary
	if binary == "" {
		binary = "caddy"
	}
	return proxy.ValidateAndReload(cmd.Context(), proxy.ExecRunner{}, binary, path)
}

func composeResult(change *composeChange) any {
	if change == nil {
		return nil
	}
	return change.result
}
func applyAuthentik(cmd *cobra.Command, c config.Config, tx *transaction.Transaction) ([]authentik.ManagedResources, error) {
	if c.Identity.Provider != "authentik" {
		return nil, nil
	}
	hasEnabled := false
	for _, a := range c.Applications {
		hasEnabled = hasEnabled || a.Enabled
	}
	if !hasEnabled {
		return nil, nil
	}
	if c.Identity.TokenSecretRef == "" {
		return nil, errors.New("identity.token_secret_ref is required to apply Authentik resources")
	}
	token, err := secrets.Get(c.Identity.TokenSecretRef)
	if err != nil {
		return nil, fmt.Errorf("load Authentik token: %w", err)
	}
	flows := c.Identity.Authentik
	if flows.AuthenticationFlow == "" || flows.AuthorizationFlow == "" || flows.InvalidationFlow == "" {
		return nil, errors.New("identity.authentik authentication_flow, authorization_flow, and invalidation_flow are required")
	}
	client := authentik.Client{BaseURL: c.Identity.BaseURL, Token: token}
	if err := client.Validate(cmd.Context()); err != nil {
		return nil, err
	}
	var created []authentik.ManagedResources
	// Access groups and MFA policies are ensured before the application
	// resources so a newly created policy group exists when an operator
	// binds it; cleanup reverses this order.
	seenGroups := map[string]bool{}
	seenPolicies := map[string]bool{}
	for _, a := range c.Applications {
		if !a.Enabled {
			continue
		}
		policy := c.Policies[a.Policy]
		for _, groupName := range policy.Groups {
			if seenGroups[groupName] {
				continue
			}
			seenGroups[groupName] = true
			group, groupCreated, err := client.EnsureGroup(cmd.Context(), groupName)
			if err != nil {
				return created, err
			}
			if !groupCreated {
				continue
			}
			created = append(created, authentik.ManagedResources{GroupPK: group.PK, GroupName: groupName, GroupCreated: true})
			if err := tx.RecordExternal(transaction.ExternalAction{Kind: "authentik_group", ID: groupName, Created: true}); err != nil {
				return created, err
			}
		}
		if policy.Authentication != "two_factor" {
			continue
		}
		policyName := managedSlug(c.Installation.Name, a.Policy, "mfa")
		if seenPolicies[policyName] {
			continue
		}
		seenPolicies[policyName] = true
		mfaPolicy, policyCreated, err := client.EnsureExpressionPolicy(cmd.Context(), authentik.ExpressionPolicyPlan{Name: policyName, Expression: authentik.MFAExpression})
		if err != nil {
			return created, err
		}
		if !policyCreated {
			continue
		}
		created = append(created, authentik.ManagedResources{PolicyPK: mfaPolicy.PK, PolicyCreated: true})
		if err := tx.RecordExternal(transaction.ExternalAction{Kind: "authentik_policy", ID: mfaPolicy.PK, Created: true}); err != nil {
			return created, err
		}
	}
	var providerPKs []int
	for id, a := range c.Applications {
		if !a.Enabled {
			continue
		}
		slug := managedSlug(c.Installation.Name, id)
		result, err := client.EnsureForwardAuthApplicationWithResult(cmd.Context(), authentik.ForwardAuthPlan{ProviderName: slug, ApplicationName: id, ApplicationSlug: slug, ExternalHost: c.Domains.Scheme + "://" + a.Hostname, AuthenticationFlow: flows.AuthenticationFlow, AuthorizationFlow: flows.AuthorizationFlow, InvalidationFlow: flows.InvalidationFlow})
		if err != nil {
			return created, err
		}
		providerPKs = append(providerPKs, result.Provider.PK)
		if result.ProviderCreated || result.ApplicationCreated {
			created = append(created, result)
			if err := tx.RecordExternal(transaction.ExternalAction{Kind: "authentik_proxy_provider", ID: fmt.Sprintf("%d", result.Provider.PK), Created: result.ProviderCreated}); err != nil {
				return created, err
			}
			if err := tx.RecordExternal(transaction.ExternalAction{Kind: "authentik_application", ID: result.ApplicationSlug, Created: result.ApplicationCreated}); err != nil {
				return created, err
			}
		}
	}
	if len(providerPKs) > 0 {
		outpostName := managedSlug(c.Installation.Name, "outpost")
		outpost, createdOutpost, err := client.EnsureOutpost(cmd.Context(), authentik.OutpostPlan{Name: outpostName, ProviderPKs: providerPKs})
		if err != nil {
			return created, err
		}
		if createdOutpost {
			// Appended last so reverse-order cleanup deletes the
			// outpost before the providers it references.
			created = append(created, authentik.ManagedResources{OutpostPK: outpost.PK, OutpostCreated: true})
			if err := tx.RecordExternal(transaction.ExternalAction{Kind: "authentik_outpost", ID: outpost.PK, Created: true}); err != nil {
				return created, err
			}
		}
	}
	return created, nil
}
func cleanupAuthentik(cmd *cobra.Command, c config.Config, created []authentik.ManagedResources) {
	if len(created) == 0 || c.Identity.Provider != "authentik" {
		return
	}
	token, err := secrets.Get(c.Identity.TokenSecretRef)
	if err != nil {
		return
	}
	client := authentik.Client{BaseURL: c.Identity.BaseURL, Token: token}
	for i := len(created) - 1; i >= 0; i-- {
		_ = client.RemoveCreated(cmd.Context(), created[i])
	}
}
func managedSlug(parts ...string) string {
	var b strings.Builder
	for _, part := range parts {
		if b.Len() > 0 {
			b.WriteByte('-')
		}
		for _, r := range strings.ToLower(part) {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				b.WriteRune(r)
			} else {
				b.WriteByte('-')
			}
		}
	}
	return "arrgate-" + strings.Trim(b.String(), "-")
}
func statusCmd(o *options) *cobra.Command {
	return &cobra.Command{Use: "status", Short: "show local ArrGate status", RunE: func(cmd *cobra.Command, args []string) error {
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		l, err := recovery.Status(s)
		if err != nil {
			return err
		}
		return emit(o, map[string]any{"state_dir": s.Root, "recovery": l})
	}}
}
func applicationsCmd(o *options) *cobra.Command {
	return &cobra.Command{Use: "applications", Short: "list configured application routes, strategies, and capability caveats", RunE: func(cmd *cobra.Command, args []string) error {
		c, err := loadConfig(o.configPath)
		if err != nil {
			return err
		}
		out := map[string]any{}
		for id, app := range c.Applications {
			entry := map[string]any{"configuration": app}
			if profile, err := catalog.Get(id); err == nil {
				entry["capability_profile"] = profile
			}
			out[id] = entry
		}
		return emit(o, out)
	}}
}
func policiesCmd(o *options) *cobra.Command {
	return &cobra.Command{Use: "policies", Short: "list configured access policies", RunE: func(cmd *cobra.Command, args []string) error {
		c, err := loadConfig(o.configPath)
		if err != nil {
			return err
		}
		return emit(o, c.Policies)
	}}
}
func logsCmd(o *options) *cobra.Command {
	var lines int
	cmd := &cobra.Command{Use: "logs", Short: "view recent redacted structured logs", RunE: func(cmd *cobra.Command, args []string) error {
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		return emit(o, tail(s.Path("logs", "arrgate.jsonl"), lines))
	}}
	cmd.Flags().IntVar(&lines, "lines", 100, "number of log lines")
	return cmd
}
func eventsCmd(o *options) *cobra.Command {
	cmd := logsCmd(o)
	cmd.Use = "events"
	cmd.Short = "view recent ArrGate audit events"
	return cmd
}
func tail(path string, limit int) []string {
	if limit < 1 {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return []string{"log unavailable: " + err.Error()}
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	return lines
}
func doctorCmd(o *options) *cobra.Command {
	return &cobra.Command{Use: "doctor", Short: "detect published-backend bypasses and expired recovery", RunE: func(cmd *cobra.Command, args []string) error {
		r, err := discovery.Scan(cmd.Context())
		if err != nil {
			return err
		}
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		l, err := recovery.Status(s)
		if err != nil {
			return err
		}
		out := map[string]any{"docker": r, "recovery": l, "critical": r.Warnings}
		if len(r.Warnings) > 0 {
			if err := emit(o, out); err != nil {
				return err
			}
			return errors.New("security warnings found")
		}
		return emit(o, out)
	}}
}
func verifyCmd(o *options) *cobra.Command {
	return &cobra.Command{Use: "verify", Short: "run safe local configuration and bypass checks", RunE: func(cmd *cobra.Command, args []string) error {
		c, err := loadConfig(o.configPath)
		if err != nil {
			return err
		}
		_, snippet, err := proxy.Generated(c)
		if err != nil {
			return err
		}
		hasEnabledApps := false
		for _, a := range c.Applications {
			hasEnabledApps = hasEnabledApps || a.Enabled
		}
		headerSanitized := !hasEnabledApps || (c.Proxy.Provider == "caddy" && strings.Contains(string(snippet), "request_header -X-Authentik-Username")) || (c.Proxy.Provider == "traefik" && strings.Contains(string(snippet), "trustForwardHeader: false"))
		failed := !headerSanitized
		checks := []validation.CheckResult{{Name: "configuration validation", Status: "passed", Severity: "info", Detail: "configuration parsed and generated proxy artifact successfully"}, {Name: "header sanitization", Status: checkStatus(headerSanitized), Severity: checkSeverity(headerSanitized), Detail: "managed proxy artifact strips client-supplied identity headers", Remediation: "use a supported Caddy or Traefik managed artifact"}}
		for id, a := range c.Applications {
			if a.Enabled {
				internal := validation.IsInternalUpstream(a.Upstream)
				if !internal {
					failed = true
				}
				checks = append(checks, validation.CheckResult{Name: id + " API separation", Status: checkStatus(internal), Severity: checkSeverity(internal), Detail: "API upstream must use private Docker DNS; authenticated API tests require an explicit secret reference.", Remediation: "use a Docker service name instead of a public, localhost, or IP endpoint"})
			}
		}
		for _, check := range validation.VerifyBrowserRoutes(cmd.Context(), c) {
			if check.Status == "failed" {
				failed = true
			}
			checks = append(checks, check)
		}
		if err := emit(o, checks); err != nil {
			return err
		}
		if failed {
			return errors.New("verification failed")
		}
		return nil
	}}
}
func checkStatus(passed bool) string {
	if passed {
		return "passed"
	}
	return "failed"
}
func checkSeverity(passed bool) string {
	if passed {
		return "info"
	}
	return "critical"
}
func backupCmd(o *options) *cobra.Command {
	var verify string
	cmd := &cobra.Command{Use: "backup [files...]", Short: "create or verify a backup archive", RunE: func(cmd *cobra.Command, args []string) error {
		if verify != "" {
			return backup.Verify(verify)
		}
		if len(args) == 0 {
			return errors.New("provide one or more files to back up")
		}
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		id, err := state.NewID()
		if err != nil {
			return err
		}
		m, err := backup.Create(s.Path("backups", id+".zip"), args)
		if err != nil {
			return err
		}
		return emit(o, m)
	}}
	cmd.Flags().StringVar(&verify, "verify", "", "verify an existing archive")
	return cmd
}
func transactionsCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{Use: "transactions", Short: "inspect transaction history and rollback metadata"}
	cmd.AddCommand(&cobra.Command{Use: "list", RunE: func(cmd *cobra.Command, _ []string) error {
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		journals, err := transaction.List(s)
		if err != nil {
			return err
		}
		return emit(o, journals)
	}})
	var id string
	show := &cobra.Command{Use: "show", RunE: func(cmd *cobra.Command, _ []string) error {
		if id == "" {
			return errors.New("--transaction is required")
		}
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		journal, err := transaction.ReadJournal(s, id)
		if err != nil {
			return err
		}
		return emit(o, journal)
	}}
	show.Flags().StringVar(&id, "transaction", "", "transaction ID")
	cmd.AddCommand(show)
	return cmd
}
func exportCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{Use: "export", Short: "create redacted diagnostic exports"}
	var output string
	bundle := &cobra.Command{Use: "support-bundle", Short: "create a redacted support bundle", RunE: func(cmd *cobra.Command, args []string) error {
		c, err := loadConfig(o.configPath)
		if err != nil {
			return err
		}
		r, err := discovery.Scan(cmd.Context())
		if err != nil {
			return err
		}
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		if output == "" {
			id, err := state.NewID()
			if err != nil {
				return err
			}
			output = s.Path("backups", "support-"+id+".zip")
		}
		contents, err := support.Create(output, c, r, s.Path("logs", "arrgate.jsonl"))
		if err != nil {
			return err
		}
		return emit(o, contents)
	}}
	bundle.Flags().StringVar(&output, "output", "", "destination archive (default: state backups directory)")
	cmd.AddCommand(bundle)
	return cmd
}
func rollbackCmd(o *options) *cobra.Command {
	var id string
	cmd := &cobra.Command{Use: "rollback", Short: "roll back a file transaction", RunE: func(cmd *cobra.Command, args []string) error {
		if id == "" {
			return errors.New("--transaction is required")
		}
		if o.nonInteractive && !o.approve {
			return errors.New("--non-interactive requires --approve for rollback")
		}
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		journal, err := transaction.ReadJournal(s, id)
		if err != nil {
			return err
		}
		if err := rollbackAuthentik(cmd, o.configPath, journal); err != nil {
			return err
		}
		if err := transaction.RollbackJournal(s, id); err != nil {
			return err
		}
		if err := rollbackReconciliations(cmd, journal); err != nil {
			return err
		}
		return emit(o, map[string]string{"transaction": id, "status": "rolled_back"})
	}}
	cmd.Flags().StringVar(&id, "transaction", "", "transaction ID")
	return cmd
}
func rollbackReconciliations(cmd *cobra.Command, journal transaction.Journal) error {
	for _, reconciliation := range journal.Reconciliations {
		switch reconciliation.Driver {
		case "docker_compose":
			if err := compose.Reconcile(cmd.Context(), compose.ExecRunner{}, reconciliation.Directory, reconciliation.ComposeFile, reconciliation.Services); err != nil {
				return fmt.Errorf("reconcile rolled-back Docker Compose services: %w", err)
			}
		default:
			return fmt.Errorf("unsupported rollback reconciliation driver %q", reconciliation.Driver)
		}
	}
	return nil
}
func rollbackAuthentik(cmd *cobra.Command, configPath string, journal transaction.Journal) error {
	if len(journal.External) == 0 {
		return nil
	}
	c, err := loadConfig(configPath)
	if err != nil {
		return fmt.Errorf("load configuration required for external rollback: %w", err)
	}
	if c.Identity.Provider != "authentik" {
		return errors.New("transaction contains Authentik resources but the current configuration does not use Authentik")
	}
	token, err := secrets.Get(c.Identity.TokenSecretRef)
	if err != nil {
		return fmt.Errorf("load Authentik token for rollback: %w", err)
	}
	var resources []authentik.ManagedResources
	resources, err = authentikExternalResources(journal)
	if err != nil {
		return err
	}
	client := authentik.Client{BaseURL: c.Identity.BaseURL, Token: token}
	for i := len(resources) - 1; i >= 0; i-- {
		if err := client.RemoveCreated(cmd.Context(), resources[i]); err != nil {
			return fmt.Errorf("rollback Authentik resource %s: %w", resources[i].ApplicationSlug, err)
		}
	}
	return nil
}

// authentikExternalResources reconstructs the created Authentik resources
// recorded in a transaction journal. Records come back in journal order so the
// caller can delete them in reverse, which removes the outpost before the
// providers it references and the policies/groups after the applications.
func authentikExternalResources(journal transaction.Journal) ([]authentik.ManagedResources, error) {
	var resources []authentik.ManagedResources
	var current authentik.ManagedResources
	for _, action := range journal.External {
		switch action.Kind {
		case "authentik_proxy_provider":
			id, err := strconv.Atoi(action.ID)
			if err != nil {
				return nil, fmt.Errorf("invalid Authentik provider ID in journal: %w", err)
			}
			current = authentik.ManagedResources{Provider: authentik.ProxyProvider{PK: id}, ProviderCreated: action.Created}
		case "authentik_application":
			current.ApplicationSlug, current.ApplicationCreated = action.ID, action.Created
			resources = append(resources, current)
			current = authentik.ManagedResources{}
		case "authentik_outpost":
			resources = append(resources, authentik.ManagedResources{OutpostPK: action.ID, OutpostCreated: action.Created})
		case "authentik_group":
			resources = append(resources, authentik.ManagedResources{GroupName: action.ID, GroupCreated: action.Created})
		case "authentik_policy":
			resources = append(resources, authentik.ManagedResources{PolicyPK: action.ID, PolicyCreated: action.Created})
		}
	}
	if current.Provider.PK != 0 {
		return nil, errors.New("incomplete Authentik transaction journal")
	}
	return resources, nil
}
func recoveryCmd(o *options) *cobra.Command {
	var duration time.Duration
	cmd := &cobra.Command{Use: "recovery", Short: "manage time-limited local recovery access"}
	enable := &cobra.Command{Use: "enable", RunE: func(cmd *cobra.Command, args []string) error {
		c, err := loadConfig(o.configPath)
		if err != nil {
			return err
		}
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		if duration == 0 {
			duration = time.Duration(c.Recovery.DefaultDuration)
		}
		l, err := recovery.Enable(s, duration, c.Recovery.AllowedNetworks)
		if err != nil {
			return err
		}
		return emit(o, map[string]any{"enabled": l.Enabled, "expires_at": l.ExpiresAt, "allowed_networks": l.AllowedNetworks, "credential": "revealed once: " + l.Token})
	}}
	enable.Flags().DurationVar(&duration, "duration", 0, "recovery duration")
	extend := &cobra.Command{Use: "extend", Short: "renew an active recovery lease without changing its token", RunE: func(cmd *cobra.Command, args []string) error {
		c, err := loadConfig(o.configPath)
		if err != nil {
			return err
		}
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		if duration == 0 {
			duration = time.Duration(c.Recovery.DefaultDuration)
		}
		lease, err := recovery.Extend(s, duration)
		if err != nil {
			return err
		}
		return emit(o, map[string]any{"enabled": lease.Enabled, "expires_at": lease.ExpiresAt, "allowed_networks": lease.AllowedNetworks})
	}}
	extend.Flags().DurationVar(&duration, "duration", 0, "new recovery duration from now")
	cmd.AddCommand(enable, extend, &cobra.Command{Use: "status", RunE: func(cmd *cobra.Command, args []string) error {
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		l, err := recovery.Status(s)
		if err != nil {
			return err
		}
		return emit(o, l)
	}}, &cobra.Command{Use: "disable", RunE: func(cmd *cobra.Command, args []string) error {
		s, err := state.Open(o.stateDir)
		if err != nil {
			return err
		}
		return recovery.Disable(s)
	}})
	return cmd
}
func secretsCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{Use: "secrets", Short: "store and inspect OS-keyring secret references"}
	var stdin bool
	set := &cobra.Command{Use: "set NAME", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if !stdin {
			return errors.New("pass --stdin to avoid exposing a secret in command history")
		}
		value, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
		if err != nil && len(value) == 0 {
			return err
		}
		if err := secrets.Set(args[0], strings.TrimSpace(value)); err != nil {
			return err
		}
		return emit(o, map[string]string{"reference": "keyring:arrgate/" + args[0], "status": "stored"})
	}}
	set.Flags().BoolVar(&stdin, "stdin", false, "read the secret from standard input")
	var reveal bool
	get := &cobra.Command{Use: "get REF", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		value, err := secrets.Get(args[0])
		if err != nil {
			return err
		}
		if reveal {
			return emit(o, map[string]string{"value": value})
		}
		return emit(o, map[string]string{"value": secrets.Redact(value), "hint": "use --reveal only after confirming the terminal is private"})
	}}
	get.Flags().BoolVar(&reveal, "reveal", false, "print the full secret")
	cmd.AddCommand(set, get)
	return cmd
}
func rotateCmd(o *options) *cobra.Command {
	return &cobra.Command{Use: "rotate NAME", Args: cobra.ExactArgs(1), Short: "replace a keyring secret with a cryptographically random value", RunE: func(cmd *cobra.Command, args []string) error {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		if err := secrets.Set(args[0], hex.EncodeToString(b)); err != nil {
			return err
		}
		return emit(o, map[string]string{"reference": "keyring:arrgate/" + args[0], "status": "rotated"})
	}}
}
func versionCmd() *cobra.Command {
	return &cobra.Command{Use: "version", Short: "print version", Run: func(cmd *cobra.Command, args []string) { fmt.Fprintln(cmd.OutOrStdout(), app.Version) }}
}
func unsupportedCmd(name string) *cobra.Command {
	return &cobra.Command{Use: name, Short: "reserved command", RunE: func(cmd *cobra.Command, args []string) error {
		return fmt.Errorf("%s is not implemented in this release; ArrGate will not emulate a security operation", name)
	}}
}

func loadConfig(path string) (config.Config, error) {
	v := viper.New()
	v.SetConfigFile(path)
	if err := v.ReadInConfig(); err != nil {
		return config.Config{}, err
	}
	b, err := os.ReadFile(v.ConfigFileUsed())
	if err != nil {
		return config.Config{}, err
	}
	return config.Parse(b)
}
func makePlan(c config.Config) (map[string]any, error) {
	name, s, err := proxy.Generated(c)
	if err != nil {
		return nil, err
	}
	warnings := []string{"Caddy must import the managed artifact before a route is protected."}
	if c.Proxy.ComposeFile == "" {
		warnings = append(warnings, "No Compose file is configured, so backend ports and application authentication will not be changed automatically.")
	} else {
		warnings = append(warnings, "Live apply validates the candidate Compose file and Caddy service before recreating only affected services.")
	}
	return map[string]any{"provider": c.Proxy.Provider, "managed_file": filepath.Join(c.Proxy.ManagedDir, name), "content": string(s), "warnings": warnings}, nil
}
func emit(o *options, v any) error {
	if o.json {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}
