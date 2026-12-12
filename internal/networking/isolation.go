package networking

import (
	"sort"

	"github.com/NolanCotter/ArrGate/internal/config"
	"github.com/NolanCotter/ArrGate/internal/discovery"
)

type AppPlan struct {
	ID                  string   `json:"id"`
	Container           string   `json:"container"`
	Published           bool     `json:"published"`
	Networks            []string `json:"networks"`
	RequiredNetwork     string   `json:"required_network"`
	SafeForExternalAuth bool     `json:"safe_for_external_auth"`
	Action              string   `json:"action"`
}
type Plan struct {
	Network      string    `json:"network"`
	Applications []AppPlan `json:"applications"`
	Blocking     []string  `json:"blocking"`
}

// PlanIsolation is deliberately a plan only. Removing Docker port publishing
// requires a compose/container recreation, so it must never be guessed or
// performed as an incidental proxy change.
func PlanIsolation(c config.Config, report discovery.Report) Plan {
	byID := map[string]discovery.Application{}
	for _, a := range report.Applications {
		byID[a.ID] = a
	}
	p := Plan{Network: c.Proxy.Network}
	for id, want := range c.Applications {
		if !want.Enabled {
			continue
		}
		found, ok := byID[id]
		entry := AppPlan{ID: id, RequiredNetwork: c.Proxy.Network}
		if !ok {
			entry.Action = "container was not discovered; confirm upstream and network manually"
			p.Blocking = append(p.Blocking, id+": configured application was not discovered")
			p.Applications = append(p.Applications, entry)
			continue
		}
		entry.Container, entry.Published, entry.Networks = found.Name, found.Published, found.Networks
		entry.SafeForExternalAuth = !found.Published
		if found.Published {
			entry.Action = "remove published ports through the stack definition before enabling External authentication"
			if want.Strategy == "external_auth" {
				p.Blocking = append(p.Blocking, id+": published backend port permits an SSO bypass")
			}
		} else {
			entry.Action = "attach to the managed proxy network through the stack definition"
		}
		p.Applications = append(p.Applications, entry)
	}
	sort.Slice(p.Applications, func(i, j int) bool { return p.Applications[i].ID < p.Applications[j].ID })
	sort.Strings(p.Blocking)
	return p
}
