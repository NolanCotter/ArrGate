package compose

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Runner makes Compose validation and service recreation testable without a Docker daemon.
type Runner interface {
	Run(context.Context, string, ...string) (stdout, stderr string, err error)
}

type ExecRunner struct {
	Binary string
}

func (r ExecRunner) Run(ctx context.Context, directory string, args ...string) (string, string, error) {
	binary := r.Binary
	if binary == "" {
		binary = "docker"
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = directory
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func Validate(ctx context.Context, runner Runner, directory, composeFile string) error {
	_, stderr, err := runner.Run(ctx, directory, "compose", "-f", composeFile, "config", "-q")
	if err != nil {
		return fmt.Errorf("validate Docker Compose: %w: %s", err, strings.TrimSpace(stderr))
	}
	return nil
}

// ValidateBytes validates a prospective Compose file from the same directory as
// the stack. Relative bind mounts and env-file references therefore resolve just
// as they will after the transactional replacement.
func ValidateBytes(ctx context.Context, runner Runner, directory string, contents []byte) error {
	f, err := os.CreateTemp(directory, ".arrgate-compose-*.yaml")
	if err != nil {
		return fmt.Errorf("stage Docker Compose validation: %w", err)
	}
	path := f.Name()
	defer os.Remove(path)
	if _, err := f.Write(contents); err != nil {
		_ = f.Close()
		return fmt.Errorf("write staged Docker Compose file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close staged Docker Compose file: %w", err)
	}
	return Validate(ctx, runner, directory, filepath.Base(path))
}

// Reconcile recreates only affected services and never invokes `compose down`.
func Reconcile(ctx context.Context, runner Runner, directory, composeFile string, services []string) error {
	if len(services) == 0 {
		return nil
	}
	args := append([]string{"compose", "-f", composeFile, "up", "-d", "--no-deps", "--force-recreate"}, services...)
	_, stderr, err := runner.Run(ctx, directory, args...)
	if err != nil {
		return fmt.Errorf("reconcile Docker Compose services: %w: %s", err, strings.TrimSpace(stderr))
	}
	return nil
}

// ValidateCaddy checks the live Caddy service before affected services are
// recreated. This catches a broken import without bringing the stack down.
func ValidateCaddy(ctx context.Context, runner Runner, directory, composeFile, service, configPath string) error {
	if service == "" {
		return fmt.Errorf("caddy Compose service is required")
	}
	if configPath == "" {
		configPath = "/etc/caddy/Caddyfile"
	}
	_, stderr, err := runner.Run(ctx, directory, "compose", "-f", composeFile, "exec", "-T", service, "caddy", "validate", "--config", configPath, "--adapter", "caddyfile")
	if err != nil {
		return fmt.Errorf("validate live Caddy configuration: %w: %s", err, strings.TrimSpace(stderr))
	}
	return nil
}
