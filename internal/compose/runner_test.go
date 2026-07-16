package compose

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

type recordedRun struct{ args []string }
type fakeRunner struct {
	runs []recordedRun
	err  error
}

func TestValidateBytesStagesComposeBesideStack(t *testing.T) {
	dir := t.TempDir()
	r := &fakeRunner{}
	if err := ValidateBytes(context.Background(), r, dir, []byte("services: {}\n")); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.runs[0].args[2], ".arrgate-compose-") {
		t.Fatalf("staged file = %q", r.runs[0].args[2])
	}
}

func (r *fakeRunner) Run(_ context.Context, _ string, args ...string) (string, string, error) {
	r.runs = append(r.runs, recordedRun{args: args})
	return "", "compose failed", r.err
}

func TestValidateUsesComposeConfig(t *testing.T) {
	r := &fakeRunner{}
	if err := Validate(context.Background(), r, "/stack", "compose.yaml"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"compose", "-f", "compose.yaml", "config", "-q"}; !reflect.DeepEqual(r.runs[0].args, want) {
		t.Fatalf("args = %#v, want %#v", r.runs[0].args, want)
	}
}

func TestReconcileOnlyTargetsRequestedServices(t *testing.T) {
	r := &fakeRunner{}
	if err := Reconcile(context.Background(), r, "/stack", "compose.yaml", []string{"caddy", "sonarr"}); err != nil {
		t.Fatal(err)
	}
	want := []string{"compose", "-f", "compose.yaml", "up", "-d", "--no-deps", "--force-recreate", "caddy", "sonarr"}
	if !reflect.DeepEqual(r.runs[0].args, want) {
		t.Fatalf("args = %#v, want %#v", r.runs[0].args, want)
	}
	r.err = errors.New("daemon unavailable")
	if err := Reconcile(context.Background(), r, "/stack", "compose.yaml", []string{"caddy"}); err == nil {
		t.Fatal("expected reconcile failure")
	}
}

func TestValidateCaddyUsesServiceExec(t *testing.T) {
	r := &fakeRunner{}
	if err := ValidateCaddy(context.Background(), r, "/stack", "compose.yaml", "caddy", ""); err != nil {
		t.Fatal(err)
	}
	want := []string{"compose", "-f", "compose.yaml", "exec", "-T", "caddy", "caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"}
	if !reflect.DeepEqual(r.runs[0].args, want) {
		t.Fatalf("args = %#v, want %#v", r.runs[0].args, want)
	}
}
