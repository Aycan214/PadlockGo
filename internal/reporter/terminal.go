package reporter

import (
	"fmt"
	"io"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/theme"
)

// TerminalOptions controls the human-readable report.
type TerminalOptions struct {
	Width int
	// MinSeverity hides less severe findings from the terminal (reports keep all).
	MinSeverity scanner.Severity
}

// Disclaimer is printed under every report.
const Disclaimer = "PadlockGo looks at certificates, TLS settings and HTTPS from the outside; it does not look for security holes in your application."

// reviewNote is shown next to findings that need review.
var reviewNote = i18n.N("PadlockGo could not see the whole picture here. Check it by hand first; don't hand it to an agent to fix blindly.")

// RenderTerminal writes the styled report to w.
func RenderTerminal(w io.Writer, st theme.Styles, rep *scanner.Report, gates scanner.Gates, opts TerminalOptions) {
	width := opts.Width
	if width <= 0 {
		width = defaultTermWidth
	}
	boxW := ClampWidth(width, 96, 40)

	counts := rep.Counts()
	findingsText := i18n.Tf("%d finding(s)", counts.Total())
	if n := len(rep.Accepted); n > 0 {
		findingsText += i18n.Tf(" (+%d ignored)", n)
	}
	header := strings.Join([]string{
		st.Brand.Render("PadlockGo") + "  " + st.Title.Render(Truncate(rep.Target, boxW-23)),
		st.Muted.Render(ScopeText(rep)),
		st.Muted.Render(strings.Join([]string{findingsText, DataText(rep), FormatDuration(rep.Duration())}, " • ")),
	}, "\n")
	if src := SourcesText(rep); src != "" {
		header += "\n" + st.Muted.Render(src)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, st.Box.Width(boxW).Render(header))
	for _, n := range rep.Notes {
		fmt.Fprintln(w, st.NewStyle().PaddingLeft(1).Width(boxW).Render(st.Muted.Render(n)))
	}

	var parts []string
	for _, sev := range scanner.AllSeverities {
		label := fmt.Sprintf("%s %d", sev.Label(), counts[sev])
		if counts[sev] == 0 {
			parts = append(parts, st.Muted.Render(label))
		} else {
			parts = append(parts, st.SeverityText(sev, label))
		}
	}
	fmt.Fprintln(w, " "+strings.Join(parts, st.Muted.Render("  •  ")))
	fmt.Fprintln(w)
	renderReadiness(w, st, scanner.ComputeReadiness(rep), boxW)
	fmt.Fprintln(w)
	renderServers(w, st, rep, boxW)
	renderClients(w, st, rep, boxW)
	renderCalendar(w, st, rep, boxW)

	shown, hidden := 0, 0
	bodyStyle := st.NewStyle().PaddingLeft(4).Width(boxW)
	for _, g := range Groups(rep) {
		if g.Severity < opts.MinSeverity {
			hidden += len(g.All)
			continue
		}
		shown++
		meta := st.Muted.Render(g.RuleID)
		if rep.BaselineApplied && g.New {
			meta += " " + st.Selected.Render(i18n.T("NEW"))
		}
		if g.NeedsReview() {
			meta += " " + st.Warning.Render(i18n.T("VERIFY"))
		}
		fmt.Fprintf(w, " %s %s  %s\n", st.SeverityBadge(g.Severity), st.Title.Render(g.Title), meta)

		var lines []string
		if same := sameEvidence(g.All); len(g.All) > 1 && same {
			lines = append(lines, st.Muted.Render(listed(places(g.All), 8)), st.Text.Render(g.Evidence))
		} else {
			for i, f := range g.All {
				if i == mostPlaces {
					lines = append(lines, st.Muted.Render("…"+i18n.Tf(" and %d more", len(g.All)-i)))
					break
				}
				lines = append(lines, st.Muted.Render(where(f)))
				if f.Evidence != "" {
					lines = append(lines, st.Text.Render(f.Evidence))
				}
			}
		}
		if g.NeedsReview() {
			lines = append(lines, st.Warning.Render(i18n.T("Verify first: "))+st.Text.Render(i18n.T(reviewNote)))
		}
		lines = append(lines, st.Success.Render(i18n.T("Fix: "))+st.Text.Render(g.Remediation))
		fmt.Fprintln(w, bodyStyle.Render(strings.Join(lines, "\n")))
		fmt.Fprintln(w)
	}
	switch {
	case shown > 0:
	case hidden > 0:
		fmt.Fprintln(w, " "+st.Muted.Render(i18n.T("No issues at or above the selected severity."))+"\n")
	default:
		// A green check mark is only for a run that saw everything.
		msg, style := i18n.T("No issues found."), st.Success
		if scanner.ComputeReadiness(rep).Verdict != scanner.VerdictReady {
			msg, style = i18n.T("No issues found in what was checked."), st.Muted
		} else {
			msg = "✓ " + msg
		}
		fmt.Fprintln(w, " "+style.Render(msg)+"\n")
	}
	if hidden > 0 {
		fmt.Fprintln(w, " "+st.Muted.Render(i18n.Tf("%d lower-severity finding(s) hidden (--min-severity %s); they are still in exported reports.", hidden, opts.MinSeverity))+"\n")
	}

	renderMissing(w, st, rep, boxW)
	renderChecks(w, st, rep, boxW)
	renderGates(w, st, rep, gates, boxW)
	fmt.Fprintln(w, st.NewStyle().PaddingLeft(1).Width(boxW).Render(st.Hint.Render(i18n.T(Disclaimer))))
	fmt.Fprintln(w)
}

// mostPlaces is how many servers of one finding the terminal lists with their
// evidence; the exported reports have all.
const mostPlaces = 6

func sameEvidence(list []scanner.Finding) bool {
	for _, f := range list {
		if f.Evidence != list[0].Evidence || f.Subject != list[0].Subject {
			return false
		}
	}
	return true
}

func section(w io.Writer, st theme.Styles, title string) {
	fmt.Fprintln(w, " "+st.Selected.Render(title))
}

// renderServers is the table of the servers, the ones with issues first.
func renderServers(w io.Writer, st theme.Styles, rep *scanner.Report, boxW int) {
	const most = 12
	servers := Servers(rep)
	if len(servers) == 0 {
		return
	}
	nameW, verW, keyW, expW := 0, 0, 0, 0
	for _, s := range servers[:min(most, len(servers))] {
		nameW, verW = max(nameW, lipgloss.Width(s.Name)), max(verW, lipgloss.Width(s.Versions))
		keyW, expW = max(keyW, lipgloss.Width(s.Key)), max(expW, lipgloss.Width(s.Expires))
	}
	// The name comes first: the issuer gets what is left, and if even that is
	// not enough, the key type is dropped as well.
	room := boxW - verW - keyW - expW - 13
	if room < nameW {
		room, keyW = room+keyW, 0
	}
	nameW = min(nameW, max(16, room))
	issuerW := min(24, room-nameW)
	section(w, st, i18n.T("Servers"))
	for i, s := range servers {
		if i == most {
			fmt.Fprintln(w, "   "+st.Muted.Render(i18n.Tf("and %d more; the HTML report shows all", len(servers)-i)))
			break
		}
		mark := st.Success.Render("✓")
		if s.Issues > 0 {
			mark = st.SeverityText(s.Worst, "●")
		}
		tls := ""
		if verW > 0 {
			tls = fmt.Sprintf("%-*s  ", verW, s.Versions)
		}
		issuer := ""
		if issuerW >= 8 {
			issuer = Truncate(s.Issuer, issuerW)
		}
		fmt.Fprintf(w, "   %s %s  %s%s  %s  %s\n", mark, st.Text.Render(fmt.Sprintf("%-*s", nameW, Truncate(s.Name, nameW))), st.Muted.Render(tls),
			st.Muted.Render(fmt.Sprintf("%-*s", keyW, Truncate(s.Key, keyW))), st.Text.Render(fmt.Sprintf("%*s", expW, s.Expires)), st.Muted.Render(issuer))
	}
	fmt.Fprintln(w)
}

// renderClients names the programs that can't connect, once for all servers
// with the same answer.
func renderClients(w io.Writer, st theme.Styles, rep *scanner.Report, boxW int) {
	const most = 3
	out := LeftOut(rep)
	if len(out) == 0 {
		return
	}
	section(w, st, i18n.T("Who can't connect"))
	body := st.NewStyle().PaddingLeft(3).Width(boxW)
	for i, g := range out {
		if i == most {
			fmt.Fprintln(w, "   "+st.Muted.Render(i18n.Tf("and %d more; the HTML report shows all", len(out)-i)))
			break
		}
		where := ""
		if len(Servers(rep)) > 1 {
			where = st.Text.Render(listed(g.Where, 4)) + st.Muted.Render(": ")
		}
		fmt.Fprintln(w, body.Render(where+st.Muted.Render(listed(g.Clients, 8))))
	}
	fmt.Fprintln(w)
}

// renderCalendar lists the days on which visitors will see errors.
func renderCalendar(w io.Writer, st theme.Styles, rep *scanner.Report, boxW int) {
	days := Calendar(rep)
	if len(days) == 0 {
		return
	}
	section(w, st, i18n.T("What breaks, and when"))
	body := st.NewStyle().PaddingLeft(3).Width(boxW)
	for _, d := range days {
		date := st.Warning.Render(dayText(d))
		if d.Passed {
			date = st.Error.Render(dayText(d))
		}
		fmt.Fprintln(w, body.Render(date+"  "+st.Text.Render(listed(d.Where, 4))+st.Muted.Render(": "+d.Reason+" ("+d.Who+")")))
	}
	fmt.Fprintln(w)
}

// renderMissing says what was not checked, why, and what to do about it.
func renderMissing(w io.Writer, st theme.Styles, rep *scanner.Report, boxW int) {
	missing := NotChecked(rep)
	if len(missing) == 0 {
		return
	}
	section(w, st, i18n.T("Not checked"))
	body := st.NewStyle().PaddingLeft(3).Width(boxW)
	for _, m := range missing {
		mark := st.Warning.Render("– ")
		if !m.Counts {
			mark = st.Muted.Render("– ")
		}
		fmt.Fprintln(w, body.Render(mark+st.Text.Render(listed(m.Where, 6)+": "+m.Reason)+st.Muted.Render(". "+m.Fix)))
	}
	fmt.Fprintln(w)
}

func renderChecks(w io.Writer, st theme.Styles, rep *scanner.Report, boxW int) {
	var parts []string
	for _, c := range rep.Checks {
		switch c.Status {
		case scanner.StatusOK:
			parts = append(parts, st.Success.Render("✓")+" "+st.Text.Render(c.ID))
		case scanner.StatusError:
			parts = append(parts, st.Error.Render("✗")+" "+st.Text.Render(c.ID))
		case scanner.StatusNotApplicable:
			parts = append(parts, st.Success.Render("✓")+" "+st.Text.Render(c.ID)+st.Muted.Render(" ("+i18n.T("nothing to check")+")"))
		default:
			parts = append(parts, st.Warning.Render("–")+" "+st.Text.Render(c.ID))
		}
	}
	note := st.NewStyle().PaddingLeft(3).Width(boxW)
	fmt.Fprintln(w, st.NewStyle().PaddingLeft(1).Width(boxW).Render(st.Muted.Render(i18n.T("Checks: "))+strings.Join(parts, "  ")))
	for _, c := range rep.FailedChecks() {
		fmt.Fprintln(w, note.Render(st.Error.Render(c.ID+": ")+st.Muted.Render(scanner.SanitizeEvidence(c.Error))))
	}
	for _, g := range UnavailableGroups(rep) {
		fmt.Fprintln(w, note.Render(st.Warning.Render(strings.Join(g.IDs, ", ")+i18n.T(" could not run: "))+st.Text.Render(i18n.T(g.Reason))))
	}
}

func renderGates(w io.Writer, st theme.Styles, rep *scanner.Report, gates scanner.Gates, boxW int) {
	line := func(passed bool, label, text string) string {
		badge := st.NewStyle().Bold(true).Foreground(theme.ColorBg).Background(theme.ColorSuccess).Padding(0, 1).Render(i18n.T("PASS"))
		if !passed {
			badge = st.NewStyle().Bold(true).Foreground(theme.ColorWhite).Background(theme.ColorDanger).Padding(0, 1).Render(i18n.T("FAIL"))
		}
		return fmt.Sprintf("%s  %s: %s", badge, st.Title.Render(label), st.Text.Render(text))
	}
	var lines []string
	if g := gates.Severity; g.Enabled {
		lines = append(lines, line(g.Passed, fmt.Sprintf("--fail-on %s", g.Threshold), g.Reason))
	} else if rep.Interrupted {
		lines = append(lines, line(false, i18n.T("Quality gate"), g.Reason))
	}
	for _, l := range gates.Limits {
		lines = append(lines, line(l.Passed, "--"+l.Name+" "+l.Limit, l.Actual))
	}
	if len(lines) == 0 {
		return
	}
	border := theme.ColorSuccess
	if !gates.Passed() {
		border = theme.ColorDanger
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, st.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(border).Padding(0, 2).Width(boxW).Render(strings.Join(lines, "\n")))
}
