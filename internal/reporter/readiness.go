package reporter

import (
	"fmt"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"io"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/theme"
)

// scoreTone buckets a 0-100 score for colouring: good, warn or bad.
func scoreTone(score int) string {
	switch {
	case score >= 80:
		return "good"
	case score >= 50:
		return "warn"
	default:
		return "bad"
	}
}

func verdictTone(v scanner.Verdict) string {
	switch v {
	case scanner.VerdictReady:
		return "good"
	case scanner.VerdictNeedsWork:
		return "warn"
	case scanner.VerdictIncomplete:
		return "muted"
	default:
		return "bad"
	}
}

func toneColor(tone string) lipgloss.Color {
	switch tone {
	case "good":
		return theme.ColorSuccess
	case "warn":
		return theme.ColorAmber
	case "muted":
		return theme.ColorMuted
	default:
		return theme.ColorDanger
	}
}

// scoreBar draws a bar of width cells filled in proportion to score.
func scoreBar(score, width int) (filled, empty string) {
	n := (score*width + 50) / 100
	n = max(0, min(width, n))
	return strings.Repeat("█", n), strings.Repeat("░", width-n)
}

// renderReadiness writes the readiness block of the terminal report.
func renderReadiness(w io.Writer, st theme.Styles, r scanner.Readiness, boxW int) {
	verdict := st.NewStyle().Bold(true).Foreground(theme.ColorBg).Background(toneColor(verdictTone(r.Verdict))).Padding(0, 1).Render(r.Verdict.Label())
	score := st.NewStyle().Bold(true).Foreground(toneColor(scoreTone(r.Score))).Render(fmt.Sprintf("%d", r.Score))
	head := fmt.Sprintf("%s  %s%s  %s", st.Title.Render(i18n.T("Readiness")), score, st.Muted.Render("/100"), verdict)

	lines := []string{head, st.Text.Render(r.Reason), ""}
	labelW := 0
	for _, c := range r.Categories {
		labelW = max(labelW, lipgloss.Width(c.Label))
	}
	barW := max(10, min(24, boxW-labelW-28))
	for _, c := range r.Categories {
		filled, empty := scoreBar(c.Score, barW)
		detail := i18n.T("no issues")
		if c.Findings > 0 {
			detail = i18n.Tf("%d finding(s)", c.Findings)
		}
		lines = append(lines, fmt.Sprintf("%s  %s%s  %s  %s",
			st.Text.Render(fmt.Sprintf("%-*s", labelW, c.Label)),
			st.NewStyle().Foreground(toneColor(scoreTone(c.Score))).Render(filled),
			st.Muted.Render(empty),
			st.NewStyle().Bold(true).Foreground(toneColor(scoreTone(c.Score))).Render(fmt.Sprintf("%3d", c.Score)),
			st.Muted.Render(detail)))
	}
	box := st.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(toneColor(verdictTone(r.Verdict))).
		Padding(0, 2).Width(boxW).Render(strings.Join(lines, "\n"))
	fmt.Fprintln(w, box)
}
