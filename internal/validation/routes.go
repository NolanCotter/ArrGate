package validation

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/NolanCotter/ArrGate/internal/config"
)

// CheckResult is a portable verification result for CLI, TUI, and JSON clients.
type CheckResult struct {
	Name        string `json:"name"`
	Target      string `json:"target,omitempty"`
	Status      string `json:"status"`
	Severity    string `json:"severity"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// Check is retained as a compatibility alias for early adapter callers.
type Check = CheckResult

// VerifyBrowserRoutes checks that unauthenticated traffic, including forged identity
// headers, cannot receive an application response.
func VerifyBrowserRoutes(ctx context.Context, c config.Config) []CheckResult {
	client := &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	checks := make([]CheckResult, 0, len(c.Applications)*2)
	for id, app := range c.Applications {
		if !app.Enabled {
			continue
		}
		target := c.Domains.Scheme + "://" + app.Hostname
		if _, err := url.ParseRequestURI(target); err != nil {
			checks = append(checks, failedCheck(id+" browser route", target, err.Error(), "correct the configured hostname before verifying browser access"))
			continue
		}
		plain, err := request(ctx, client, target, false)
		if err != nil {
			checks = append(checks, failedCheck(id+" browser route", target, err.Error(), "confirm the proxy is reachable and its certificate is trusted"))
			continue
		}
		if !isUnauthenticated(plain.StatusCode) {
			checks = append(checks, failedCheck(id+" browser route", target, fmt.Sprintf("unauthenticated request returned %d", plain.StatusCode), "check the managed proxy import and Authentik forward-auth configuration"))
			continue
		}
		checks = append(checks, CheckResult{Name: id + " browser route", Target: target, Status: "passed", Severity: "info", Detail: fmt.Sprintf("unauthenticated request returned %d", plain.StatusCode)})
		spoofed, err := request(ctx, client, target, true)
		if err != nil {
			checks = append(checks, failedCheck(id+" spoofed identity headers", target, err.Error(), "confirm the proxy is reachable and its certificate is trusted"))
			continue
		}
		if !isUnauthenticated(spoofed.StatusCode) {
			checks = append(checks, failedCheck(id+" spoofed identity headers", target, fmt.Sprintf("spoofed request returned %d", spoofed.StatusCode), "ensure identity headers are stripped before forward authentication"))
			continue
		}
		checks = append(checks, CheckResult{Name: id + " spoofed identity headers", Target: target, Status: "passed", Severity: "info", Detail: fmt.Sprintf("spoofed request returned %d", spoofed.StatusCode)})
	}
	return checks
}
func failedCheck(name, target, detail, remediation string) CheckResult {
	return CheckResult{Name: name, Target: target, Status: "failed", Severity: "critical", Detail: detail, Remediation: remediation}
}
func request(ctx context.Context, client *http.Client, target string, spoof bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if spoof {
		req.Header.Set("X-Authentik-Username", "attacker")
		req.Header.Set("X-Authentik-Groups", "media-admins")
		req.Header.Set("X-Forwarded-User", "attacker@example.invalid")
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	response.Body.Close()
	return response, nil
}
func isUnauthenticated(code int) bool {
	return code == http.StatusUnauthorized || code == http.StatusForbidden || (code >= 300 && code < 400)
}
func IsInternalUpstream(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host != "" && host != "localhost" && host != "127.0.0.1" && !strings.Contains(host, ".")
}
