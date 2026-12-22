package tui

import (
	"os"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/theme"
)

func press(t *testing.T, m tea.Model, keys ...string) (tea.Model, bool) {
	t.Helper()
	quit := false
	for _, k := range keys {
		msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		switch k {
		case "enter":
			msg = tea.KeyMsg{Type: tea.KeyEnter}
		case "esc":
			msg = tea.KeyMsg{Type: tea.KeyEsc}
		case "tab":
			msg = tea.KeyMsg{Type: tea.KeyTab}
		case "ctrl+c":
			msg = tea.KeyMsg{Type: tea.KeyCtrlC}
		}
		var cmd tea.Cmd
		m, cmd = m.Update(msg)
		if cmd != nil {
			_, quit = cmd().(tea.QuitMsg)
		}
	}
	return m, quit
}

func TestForm(t *testing.T) {
	m, quit := press(t, newForm(""), "enter")
	if f := m.(form); quit || f.submitted || !strings.Contains(f.View(), "enter a domain") {
		t.Errorf("an empty form was accepted: %+v", f.errMsg)
	}
	m, quit = press(t, newForm(""), "example.com", "tab", "enter")
	if f := m.(form); !quit || !f.submitted || f.path() != "example.com" {
		t.Errorf("%v %v %q", quit, f.submitted, f.path())
	}
	if m, quit := press(t, newForm("example.com"), "esc"); !quit || m.(form).submitted {
		t.Error("Esc must leave without a check")
	}
	// A file from Explorer's "Copy as path", pasted with its line break.
	m, _ = newForm("").Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("\"C:\\certs\\my site.pem\"\r\n"), Paste: true})
	if f := m.(form); f.submitted || f.path() != `C:\certs\my site.pem` {
		t.Errorf("%v %q", f.submitted, f.path())
	}
}

func TestAfter(t *testing.T) {
	t.Chdir(t.TempDir())
	now := time.Now()
	ok := after{st: theme.New(nil), width: 80, rep: &scanner.Report{Target: "example.com", StartedAt: now, FinishedAt: now}}
	m, quit := press(t, ok, "h", "j", "s")
	files, _ := os.ReadDir(".")
	if quit || len(files) != 3 || !strings.Contains(m.View(), "Saved padlockgo-report-") {
		t.Errorf("%d files\n%s", len(files), m.View())
	}
	if m, quit := press(t, ok, "enter"); !quit || m.(after).quit {
		t.Error("Enter must lead back to the form")
	}
	for _, k := range []string{"q", "ctrl+c"} {
		if m, quit := press(t, ok, k); !quit || !m.(after).quit {
			t.Errorf("%s must end the program", k)
		}
	}
	// After a failed check there is nothing to save.
	failed := after{st: theme.New(nil), width: 80}
	m, _ = press(t, failed, "h")
	if files, _ := os.ReadDir("."); len(files) != 3 || strings.Contains(m.View(), "HTML") {
		t.Errorf("%d files\n%s", len(files), m.View())
	}
	// A report that could not be written says so instead of "Saved".
	block := after{st: theme.New(nil), width: 80, rep: ok.rep}
	block.save("nonsense")
	if block.savedMsg != "" || block.errMsg == "" {
		t.Errorf("%+v", block)
	}
}

func TestFitsNarrowWindows(t *testing.T) {
	defer i18n.SetLang("en")
	for _, lang := range []string{"en", "tr"} {
		if err := i18n.SetLang(lang); err != nil {
			t.Fatal(err)
		}
		for _, w := range []int{50, 80, 200} {
			m, _ := newForm("").Update(tea.WindowSizeMsg{Width: w})
			n, _ := after{st: theme.New(nil), rep: &scanner.Report{}}.Update(tea.WindowSizeMsg{Width: w})
			for _, v := range []string{m.View(), n.View()} {
				if got := lipgloss.Width(v); got > w {
					t.Errorf("%s: %d columns in a window of %d\n%s", lang, got, w, v)
				}
			}
		}
	}
}
