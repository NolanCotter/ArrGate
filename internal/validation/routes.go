package validation

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/arrgate/arrgate/internal/config"
)

type Check struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// VerifyBrowserRoutes checks that unauthenticated traffic, including forged identity
// headers, cannot receive an application response.
func VerifyBrowserRoutes(ctx context.Context, c config.Config) []Check {
	client := &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	checks := make([]Check, 0, len(c.Applications)*2)
	for id, app := range c.Applications {
		if !app.Enabled {
			continue
		}
		target := c.Domains.Scheme + "://" + app.Hostname
		if _, err := url.ParseRequestURI(target); err != nil {
			checks = append(checks, Check{Name: id + " browser route", Target: target, Status: "failed", Detail: err.Error()})
			continue
		}
		plain, err := request(ctx, client, target, false)
		if err != nil {
			checks = append(checks, Check{Name: id + " browser route", Target: target, Status: "failed", Detail: err.Error()})
			continue
		}
		if !isUnauthenticated(plain.StatusCode) {
			checks = append(checks, Check{Name: id + " browser route", Target: target, Status: "failed", Detail: fmt.Sprintf("unauthenticated request returned %d", plain.StatusCode)})
			continue
		}
		checks = append(checks, Check{Name: id + " browser route", Target: target, Status: "passed", Detail: fmt.Sprintf("unauthenticated request returned %d", plain.StatusCode)})
		spoofed, err := request(ctx, client, target, true)
		if err != nil {
			checks = append(checks, Check{Name: id + " spoofed identity headers", Target: target, Status: "failed", Detail: err.Error()})
			continue
		}
		if !isUnauthenticated(spoofed.StatusCode) {
			checks = append(checks, Check{Name: id + " spoofed identity headers", Target: target, Status: "failed", Detail: fmt.Sprintf("spoofed request returned %d", spoofed.StatusCode)})
			continue
		}
		checks = append(checks, Check{Name: id + " spoofed identity headers", Target: target, Status: "passed", Detail: fmt.Sprintf("spoofed request returned %d", spoofed.StatusCode)})
	}
	return checks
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
