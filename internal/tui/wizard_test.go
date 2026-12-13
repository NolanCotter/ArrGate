package tui

import (
	"strings"
	"testing"

	"github.com/NolanCotter/ArrGate/internal/config"
	tea "github.com/charmbracelet/bubbletea"
)

func typeText(m tea.Model, text string) tea.Model {
	for _, r := range text {
		m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	return m
}

func pressKey(m tea.Model, key tea.KeyType) tea.Model {
	m, _ = m.Update(tea.KeyMsg{Type: key})
	return m
}

// clearInput erases the focused text input deterministically.
func clearInput(m tea.Model) tea.Model {
	for i := 0; i < 128; i++ {
		m = pressKey(m, tea.KeyBackspace)
	}
	return m
}

// driveToReview fills every interactive step with explicit values.
func driveToReview(t *testing.T) Wizard {
	t.Helper()
	m := tea.Model(NewWizard(config.Default()))
	// name: clear and set
	m = clearInput(m)
	m = typeText(m, "lab-gate")
	m = pressKey(m, tea.KeyEnter)
	// domain
	m = clearInput(m)
	m = typeText(m, "lab.example")
	m = pressKey(m, tea.KeyEnter)
	// proxy: caddy -> traefik
	m = pressKey(m, tea.KeyRight)
	m = pressKey(m, tea.KeyEnter)
	// import: skip
	m = pressKey(m, tea.KeyEnter)
	// policy name
	m = clearInput(m)
	m = typeText(m, "admins")
	m = pressKey(m, tea.KeyEnter)
	// auth: two_factor -> none
	m = pressKey(m, tea.KeyRight)
	m = pressKey(m, tea.KeyEnter)
	w := m.(Wizard)
	if w.step != stepReview {
		t.Fatalf("expected review step, at %d; view:\n%s", w.step, w.View())
	}
	return w
}

func TestWizardFlowProducesConfig(t *testing.T) {
	w := driveToReview(t)
	m, _ := w.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	w = m.(Wizard)
	if w.Done() == nil || w.Done().Cancelled {
		t.Fatal("wizard did not complete")
	}
	c := w.Done().Config
	if c.Installation.Name != "lab-gate" {
		t.Fatalf("name=%q", c.Installation.Name)
	}
	if c.Domains.Base != "lab.example" {
		t.Fatalf("domain=%q", c.Domains.Base)
	}
	if c.Proxy.Provider != "traefik" {
		t.Fatalf("proxy=%q", c.Proxy.Provider)
	}
	if p, ok := c.Policies["admins"]; !ok || p.Authentication != "none" {
		t.Fatalf("policy=%#v", c.Policies)
	}
}

func TestWizardReviewGolden(t *testing.T) {
	w := driveToReview(t)
	want := strings.Join([]string{
		"ArrGate setup wizard",
		"step 7/7",
		"",
		"Review",
		"installation: lab-gate",
		"domain:       lab.example",
		"proxy:        traefik",
		"import:       (none)",
		"policy:       admins (none)",
		"",
		"y write configuration   esc back   ctrl+c cancel",
	}, "\n")
	if got := w.View(); got != want {
		t.Fatalf("golden mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestWizardCancel(t *testing.T) {
	m := tea.Model(NewWizard(config.Default()))
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	w := m.(Wizard)
	if w.Done() == nil || !w.Done().Cancelled {
		t.Fatal("ctrl+c must cancel")
	}
	// esc on the first step also cancels.
	m = NewWizard(config.Default())
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if w := m.(Wizard); w.Done() == nil || !w.Done().Cancelled {
		t.Fatal("esc on first step must cancel")
	}
}

func TestWizardValidation(t *testing.T) {
	m := tea.Model(NewWizard(config.Default()))
	// Empty name is rejected.
	m = clearInput(m)
	m = pressKey(m, tea.KeyEnter)
	if w := m.(Wizard); w.step != stepName || !strings.Contains(w.View(), "installation name is required") {
		t.Fatalf("empty name not rejected:\n%s", w.View())
	}
	// Dotless domain is rejected.
	m = typeText(m, "x")
	m = pressKey(m, tea.KeyEnter)
	m = clearInput(m)
	m = typeText(m, "nodot")
	m = pressKey(m, tea.KeyEnter)
	if w := m.(Wizard); w.step != stepZone || !strings.Contains(w.View(), "at least one dot") {
		t.Fatalf("dotless domain not rejected:\n%s", w.View())
	}
	// esc goes back and preserves the entered name.
	m = pressKey(m, tea.KeyEsc)
	if w := m.(Wizard); w.step != stepName || !strings.Contains(w.input.Value(), "x") {
		t.Fatalf("back did not restore name: %#v", w)
	}
}

func TestWizardImportPathCarried(t *testing.T) {
	m := tea.Model(NewWizard(config.Default()))
	m = pressKey(m, tea.KeyEnter) // name
	m = typeText(m, "example.com")
	m = pressKey(m, tea.KeyEnter) // domain
	m = pressKey(m, tea.KeyEnter) // proxy (default caddy)
	m = typeText(m, "/tmp/old.yaml")
	m = pressKey(m, tea.KeyEnter) // import
	m = pressKey(m, tea.KeyEnter) // policy
	m = pressKey(m, tea.KeyEnter) // auth
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	w := m.(Wizard)
	if w.Done() == nil || w.Done().ImportPath != "/tmp/old.yaml" {
		t.Fatalf("import path not carried: %#v step=%d view=%s", w.Done(), w.step, w.View())
	}
}
