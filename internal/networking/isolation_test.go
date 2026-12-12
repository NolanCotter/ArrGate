package networking

import (
	"github.com/NolanCotter/ArrGate/internal/config"
	"github.com/NolanCotter/ArrGate/internal/discovery"
	"testing"
)

func TestPublishedExternalAuthIsBlocking(t *testing.T) {
	c := config.Default()
	c.Applications["sonarr"] = config.Application{Enabled: true, Strategy: "external_auth"}
	p := PlanIsolation(c, discovery.Report{Applications: []discovery.Application{{ID: "sonarr", Name: "sonarr", Published: true}}})
	if len(p.Blocking) != 1 || p.Applications[0].SafeForExternalAuth {
		t.Fatalf("unexpected plan %#v", p)
	}
}
