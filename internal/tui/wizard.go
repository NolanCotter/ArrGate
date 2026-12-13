package tui

import (
	"fmt"
	"strings"

	"github.com/NolanCotter/ArrGate/internal/config"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

// WizardDone is the wizard's result. Exactly one of Cancelled or a
// usable Config is set. ImportPath is carried through for the caller to
// merge applications from an existing configuration.
type WizardDone struct {
	Config     config.Config
	ImportPath string
	Cancelled  bool
}

type wizardStep int

const (
	stepName wizardStep = iota
	stepZone
	stepProxy
	stepImport
	stepPolicy
	stepAuth
	stepReview

	wizardStepCount = int(stepReview) + 1
)

var (
	proxyChoices = []string{"caddy", "traefik", "nginx", "npm"}
	authChoices  = []string{"password", "two_factor", "none"}
	stepTitles   = map[wizardStep]string{
		stepName:   "Installation name",
		stepZone:   "DNS zone",
		stepProxy:  "Proxy provider",
		stepImport: "Import existing config (optional)",
		stepPolicy: "Default policy name",
		stepAuth:   "Default policy authentication",
		stepReview: "Review",
	}
)

// Wizard is a testable setup state machine. It performs no I/O: the
// caller writes the returned configuration and merges ImportPath.
type Wizard struct {
	step       wizardStep
	name       string
	zone       string
	proxy      int
	importPath string
	policy     string
	auth       int
	input      textinput.Model
	done       *WizardDone
	errText    string
}

// NewWizard starts a wizard seeded from the defaults of base.
func NewWizard(base config.Config) Wizard {
	in := textinput.New()
	in.CharLimit = 128
	w := Wizard{
		name:   base.Installation.Name,
		zone:   base.Domains.Base,
		proxy:  0,
		policy: "media_admins",
		auth:   1,
	}
	for i, p := range proxyChoices {
		if p == base.Proxy.Provider {
			w.proxy = i
		}
	}
	w.resetInput()
	return w
}

func (w *Wizard) resetInput() {
	w.input = textinput.New()
	w.input.CharLimit = 128
	w.input.Focus()
	switch w.step {
	case stepName:
		w.input.SetValue(w.name)
		w.input.Placeholder = "home-media"
	case stepZone:
		w.input.SetValue(w.zone)
		w.input.Placeholder = "example.com"
	case stepImport:
		w.input.SetValue(w.importPath)
		w.input.Placeholder = "/path/to/arrgate.yaml (empty to skip)"
	case stepPolicy:
		w.input.SetValue(w.policy)
		w.input.Placeholder = "media_admins"
	}
}

func (w Wizard) Init() tea.Cmd { return textinput.Blink }

func (w Wizard) Done() *WizardDone { return w.done }

func (w Wizard) advance() Wizard {
	if w.step == stepReview {
		c := config.Default()
		c.Installation.Name = w.name
		c.Domains.Base = w.zone
		c.Proxy.Provider = proxyChoices[w.proxy]
		if _, ok := c.Policies[w.policy]; !ok {
			c.Policies[w.policy] = config.Policy{Authentication: authChoices[w.auth]}
		}
		if err := c.Validate(); err != nil {
			w.errText = err.Error()
			return w
		}
		w.done = &WizardDone{Config: c, ImportPath: w.importPath}
		return w
	}
	w.step++
	w.errText = ""
	w.resetInput()
	return w
}

func (w Wizard) back() Wizard {
	if w.step == stepName {
		w.done = &WizardDone{Cancelled: true}
		return w
	}
	w.step--
	w.errText = ""
	w.resetInput()
	return w
}

func (w Wizard) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	key, isKey := msg.(tea.KeyMsg)
	if isKey {
		switch key.String() {
		case "ctrl+c":
			w.done = &WizardDone{Cancelled: true}
			return w, tea.Quit
		case "esc":
			w = w.back()
			if w.done != nil {
				return w, tea.Quit
			}
			return w, nil
		case "enter":
			if w.step == stepReview {
				// Enter on review is an explicit no: go back.
				return w.back(), nil
			}
			if w.step == stepName && strings.TrimSpace(w.input.Value()) == "" {
				w.errText = "installation name is required"
				return w, nil
			}
			if w.step == stepZone && !strings.Contains(w.input.Value(), ".") {
				w.errText = "domain must contain at least one dot (e.g. example.com)"
				return w, nil
			}
			switch w.step {
			case stepName:
				w.name = strings.TrimSpace(w.input.Value())
			case stepZone:
				w.zone = strings.ToLower(strings.TrimSpace(w.input.Value()))
			case stepImport:
				w.importPath = strings.TrimSpace(w.input.Value())
			case stepPolicy:
				if strings.TrimSpace(w.input.Value()) == "" {
					w.errText = "policy name is required"
					return w, nil
				}
				w.policy = strings.TrimSpace(w.input.Value())
			}
			return w.advance(), nil
		case "left", "h", "right", "l", "tab":
			// Choice shortcuts only apply on choice steps; at text
			// steps these keys must reach the input (typing "jellyfin").
			if w.step != stepProxy && w.step != stepAuth {
				break
			}
			delta := 1
			if key.String() == "left" || key.String() == "h" {
				delta = -1
			}
			if w.step == stepProxy {
				w.proxy = (w.proxy + len(proxyChoices) + delta) % len(proxyChoices)
			} else {
				w.auth = (w.auth + len(authChoices) + delta) % len(authChoices)
			}
			return w, nil
		case "y":
			if w.step == stepReview {
				return w.advance(), tea.Quit
			}
		}
	}
	var cmd tea.Cmd
	w.input, cmd = w.input.Update(msg)
	return w, cmd
}

func (w Wizard) View() string {
	lines := []string{
		titleStyle.Render("ArrGate setup wizard"),
		mutedStyle.Render(fmt.Sprintf("step %d/%d", int(w.step)+1, wizardStepCount)),
		"",
		titleStyle.Render(stepTitles[w.step]),
	}
	switch w.step {
	case stepProxy:
		lines = append(lines, choiceLine(proxyChoices, w.proxy))
	case stepAuth:
		lines = append(lines, choiceLine(authChoices, w.auth))
	case stepReview:
		lines = append(lines,
			fmt.Sprintf("installation: %s", w.name),
			fmt.Sprintf("domain:       %s", w.zone),
			fmt.Sprintf("proxy:        %s", proxyChoices[w.proxy]),
			fmt.Sprintf("import:       %s", orNone(w.importPath)),
			fmt.Sprintf("policy:       %s (%s)", w.policy, authChoices[w.auth]),
			"",
			okStyle.Render("y")+" write configuration   "+mutedStyle.Render("esc back   ctrl+c cancel"),
		)
	default:
		lines = append(lines, w.input.View())
	}
	if w.errText != "" {
		lines = append(lines, "", warnStyle.Render(w.errText))
	}
	if w.step != stepReview {
		lines = append(lines, "", mutedStyle.Render("enter next   ←/→ change   esc back   ctrl+c cancel"))
	}
	return strings.Join(lines, "\n")
}

func choiceLine(choices []string, selected int) string {
	out := make([]string, 0, len(choices))
	for i, c := range choices {
		if i == selected {
			out = append(out, okStyle.Render("["+c+"]"))
		} else {
			out = append(out, mutedStyle.Render(c))
		}
	}
	return strings.Join(out, "  ")
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
