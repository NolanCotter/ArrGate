package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/NolanCotter/ArrGate/internal/discovery"
	"github.com/charmbracelet/bubbles/help"
	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("63"))
	warnStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	okStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	mutedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
)

// keyMap keeps the dashboard hints discoverable without a second key parser.
type keyMap struct{}

func (keyMap) ShortHelp() []key.Binding {
	return []key.Binding{
		key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "rescan")),
		key.NewBinding(key.WithKeys("?"), key.WithHelp("?", "more")),
		key.NewBinding(key.WithKeys("q"), key.WithHelp("q", "quit")),
	}
}
func (keyMap) FullHelp() [][]key.Binding {
	return [][]key.Binding{{key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "rescan Docker discovery")), key.NewBinding(key.WithKeys("q"), key.WithHelp("q", "quit"))}}
}

type reportMsg struct {
	report discovery.Report
	err    error
}

// Dashboard is the read-only landing screen. It never mutates Docker; rescan
// re-runs the same discovery the CLI uses.
type Dashboard struct {
	report   discovery.Report
	help     help.Model
	keys     keyMap
	scan     func(context.Context) (discovery.Report, error)
	scanning bool
	err      error
}

func NewDashboard(report discovery.Report) Dashboard {
	return newDashboard(report, discovery.Scan)
}

func newDashboard(report discovery.Report, scan func(context.Context) (discovery.Report, error)) Dashboard {
	return Dashboard{report: report, help: help.New(), scan: scan}
}

func (m Dashboard) Init() tea.Cmd { return nil }
func (m Dashboard) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "r":
			if m.scan == nil || m.scanning {
				return m, nil
			}
			m.scanning, m.err = true, nil
			return m, func() tea.Msg {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				report, err := m.scan(ctx)
				return reportMsg{report: report, err: err}
			}
		case "?":
			m.help.ShowAll = !m.help.ShowAll
			return m, nil
		}
	case reportMsg:
		m.scanning = false
		m.err = msg.err
		if msg.err == nil {
			m.report = msg.report
		}
		return m, nil
	}
	return m, nil
}
func (m Dashboard) View() string {
	published := 0
	for _, application := range m.report.Applications {
		if application.Published {
			published++
		}
	}
	lines := []string{titleStyle.Render("ArrGate — Authentication Security"), ""}
	status := fmt.Sprintf("Docker: %t   Protected applications discovered: %d   Published-backend risks: %d", m.report.DockerReady, len(m.report.Applications), published)
	if m.scanning {
		status += mutedStyle.Render("   rescanning…")
	}
	lines = append(lines, status)
	if m.err != nil {
		lines = append(lines, warnStyle.Render("rescan failed: "+m.err.Error()))
	}
	lines = append(lines, "")
	if len(m.report.Applications) == 0 {
		lines = append(lines, mutedStyle.Render("No known media applications discovered."))
	}
	for _, a := range m.report.Applications {
		entry := fmt.Sprintf("%-16s %-28s %s", a.ID, a.Name, okStyle.Render("private candidate"))
		if a.Published {
			entry = fmt.Sprintf("%-16s %-28s %s", a.ID, a.Name, warnStyle.Render("warning: published backend"))
		}
		lines = append(lines, entry)
	}
	if len(m.report.Warnings) > 0 {
		lines = append(lines, "", warnStyle.Render(strings.Join(m.report.Warnings, "\n")))
	}
	lines = append(lines, "", m.help.View(m.keys), mutedStyle.Render("use 'arrgate doctor' for full checks"))
	return strings.Join(lines, "\n")
}
