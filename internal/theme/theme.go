// Package theme holds the Larch Studios palette shared with tensgo so the
// tools look like one family. Styles are bound to a lipgloss renderer so output
// written to stderr gets the right color profile.
package theme

import (
	"github.com/charmbracelet/lipgloss"

	"github.com/Aycan214/padlockgo/internal/scanner"
)

// Larch Studios palette (same values as tensgo).
const (
	ColorBg      = lipgloss.Color("#0B0D0C")
	ColorBrand   = lipgloss.Color("#DE8B4B")
	ColorSuccess = lipgloss.Color("#6B8E7A")
	ColorText    = lipgloss.Color("#ECEAE6")
	ColorMuted   = lipgloss.Color("#6C7075")
	ColorAmber   = lipgloss.Color("#C89B54")
	ColorDanger  = lipgloss.Color("#C85A48")
	ColorWhite   = lipgloss.Color("#FFFFFF")
)

// SeverityColor returns the accent color for a severity.
func SeverityColor(s scanner.Severity) lipgloss.Color {
	switch s {
	case scanner.SeverityCritical, scanner.SeverityHigh:
		return ColorDanger
	case scanner.SeverityMedium:
		return ColorBrand
	case scanner.SeverityLow:
		return ColorAmber
	default:
		return ColorMuted
	}
}

// Styles is a set of styles bound to one renderer.
type Styles struct {
	r *lipgloss.Renderer

	Brand    lipgloss.Style
	Title    lipgloss.Style
	Text     lipgloss.Style
	Muted    lipgloss.Style
	Hint     lipgloss.Style
	Selected lipgloss.Style
	Success  lipgloss.Style
	Error    lipgloss.Style
	Warning  lipgloss.Style
	Box      lipgloss.Style
}

// New builds styles for renderer r (lipgloss.DefaultRenderer() if nil).
func New(r *lipgloss.Renderer) Styles {
	if r == nil {
		r = lipgloss.DefaultRenderer()
	}
	return Styles{
		r:        r,
		Brand:    r.NewStyle().Bold(true).Foreground(ColorBg).Background(ColorBrand).Padding(0, 1),
		Title:    r.NewStyle().Bold(true).Foreground(ColorText),
		Text:     r.NewStyle().Foreground(ColorText),
		Muted:    r.NewStyle().Foreground(ColorMuted),
		Hint:     r.NewStyle().Foreground(ColorMuted).Italic(true),
		Selected: r.NewStyle().Bold(true).Foreground(ColorBrand),
		Success:  r.NewStyle().Bold(true).Foreground(ColorSuccess),
		Error:    r.NewStyle().Bold(true).Foreground(ColorDanger),
		Warning:  r.NewStyle().Bold(true).Foreground(ColorAmber),
		Box:      r.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(ColorMuted).Padding(1, 2),
	}
}

// NewStyle returns an empty style on the same renderer.
func (s Styles) NewStyle() lipgloss.Style { return s.r.NewStyle() }

// SeverityBadge renders a filled badge such as " HIGH ".
func (s Styles) SeverityBadge(sev scanner.Severity) string {
	fg := ColorBg
	if sev == scanner.SeverityCritical || sev == scanner.SeverityHigh {
		fg = ColorWhite
	}
	st := s.r.NewStyle().Bold(true).Foreground(fg).Background(SeverityColor(sev)).Padding(0, 1)
	if sev == scanner.SeverityHigh {
		// Distinguish HIGH from CRITICAL: outlined text instead of a filled badge.
		st = s.r.NewStyle().Bold(true).Foreground(ColorDanger).Padding(0, 1)
	}
	return st.Render(sev.Label())
}

// SeverityText colors text with the severity's accent color.
func (s Styles) SeverityText(sev scanner.Severity, text string) string {
	return s.r.NewStyle().Bold(true).Foreground(SeverityColor(sev)).Render(text)
}
