package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NolanCotter/ArrGate/internal/discovery"
	tea "github.com/charmbracelet/bubbletea"
)

func keyMsg(key string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)}
}

func TestDashboardRendersDiscoveredApplications(t *testing.T) {
	view := NewDashboard(discovery.Report{DockerReady: true, Applications: []discovery.Application{{ID: "sonarr", Name: "sonarr", Published: true}}}).View()
	if !strings.Contains(view, "sonarr") || !strings.Contains(view, "published backend") || !strings.Contains(view, "rescan") {
		t.Fatalf("unexpected view:\n%s", view)
	}
}

func TestDashboardRescanReplacesReportAndClearsErrors(t *testing.T) {
	calls := 0
	m := newDashboard(discovery.Report{}, func(context.Context) (discovery.Report, error) {
		calls++
		return discovery.Report{DockerReady: true, Applications: []discovery.Application{{ID: "radarr", Name: "radarr"}}}, nil
	})
	model, cmd := m.Update(keyMsg("r"))
	if cmd == nil {
		t.Fatal("rescan must schedule a command")
	}
	m = model.(Dashboard)
	if !m.scanning || !strings.Contains(m.View(), "rescanning") {
		t.Fatalf("expected scanning state, got %#v", m)
	}
	model, _ = m.Update(cmd())
	m = model.(Dashboard)
	if m.scanning || calls != 1 || len(m.report.Applications) != 1 || m.report.Applications[0].ID != "radarr" {
		t.Fatalf("unexpected rescan result: %#v", m)
	}
	if strings.Contains(m.View(), "rescan failed") {
		t.Fatalf("successful rescan must clear errors:\n%s", m.View())
	}
}

func TestDashboardRescanErrorKeepsPreviousReport(t *testing.T) {
	m := newDashboard(discovery.Report{Applications: []discovery.Application{{ID: "sonarr", Name: "sonarr"}}}, func(context.Context) (discovery.Report, error) {
		return discovery.Report{}, errors.New("docker unavailable")
	})
	model, cmd := m.Update(keyMsg("r"))
	m = model.(Dashboard)
	model, _ = m.Update(cmd())
	m = model.(Dashboard)
	if m.err == nil || !strings.Contains(m.View(), "docker unavailable") || len(m.report.Applications) != 1 {
		t.Fatalf("failed rescan should keep the last report and show the error: %#v", m)
	}
}

func TestDashboardQuitAndHelp(t *testing.T) {
	model, cmd := NewDashboard(discovery.Report{}).Update(keyMsg("q"))
	if cmd == nil || model == nil {
		t.Fatal("q must quit the dashboard")
	}
	m := NewDashboard(discovery.Report{})
	model, _ = m.Update(keyMsg("?"))
	if !model.(Dashboard).help.ShowAll {
		t.Fatal("? must expand the help view")
	}
}
