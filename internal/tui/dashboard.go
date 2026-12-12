package tui

import (
	"fmt"
	"strings"

	"github.com/NolanCotter/ArrGate/internal/discovery"
	"github.com/charmbracelet/bubbles/help"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type Dashboard struct {
	report discovery.Report
	help   help.Model
}

func NewDashboard(report discovery.Report) Dashboard {
	return Dashboard{report: report, help: help.New()}
}
func (m Dashboard) Init() tea.Cmd { return nil }
func (m Dashboard) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok && (k.String() == "q" || k.String() == "ctrl+c") {
		return m, tea.Quit
	}
	return m, nil
}
func (m Dashboard) View() string {
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("63")).Render("ArrGate — Authentication Security")
	published := 0
	for _, application := range m.report.Applications {
		if application.Published {
			published++
		}
	}
	lines := []string{title, "", fmt.Sprintf("Docker: %t   Protected applications discovered: %d   Published-backend risks: %d", m.report.DockerReady, len(m.report.Applications), published), ""}
	for _, a := range m.report.Applications {
		status := "private candidate"
		if a.Published {
			status = "warning: published backend"
		}
		lines = append(lines, fmt.Sprintf("%-16s %-28s %s", a.ID, a.Name, status))
	}
	if len(m.report.Warnings) > 0 {
		lines = append(lines, "", lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Render(strings.Join(m.report.Warnings, "\n")))
	}
	lines = append(lines, "", "q quit  •  use 'arrgate doctor' for full checks")
	return strings.Join(lines, "\n")
}
