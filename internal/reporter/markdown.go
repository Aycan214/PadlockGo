package reporter

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Aycan214/certgate/internal/i18n"
	"github.com/Aycan214/certgate/internal/scanner"
)

var severityEmoji = map[scanner.Severity]string{
	scanner.SeverityCritical: "🟥",
	scanner.SeverityHigh:     "🟧",
	scanner.SeverityMedium:   "🟨",
	scanner.SeverityLow:      "🟦",
	scanner.SeverityInfo:     "⬜",
}

var verdictEmoji = map[scanner.Verdict]string{
	scanner.VerdictReady:      "🟢",
	scanner.VerdictNeedsWork:  "🟠",
	scanner.VerdictNotReady:   "🔴",
	scanner.VerdictIncomplete: "⚪",
}

// RenderMarkdown produces a summary suited to PR comments and GitHub step summaries.
func RenderMarkdown(rep *scanner.Report, gates scanner.Gates) string {
	var b strings.Builder

	status := "✅ " + i18n.T("PASS")
	switch {
	case !gates.Passed():
		status = "❌ " + i18n.T("FAIL")
	case !gates.Enabled():
		status = "ℹ️ " + i18n.T("REPORT")
	}
	fmt.Fprintf(&b, "## %s — %s\n\n", status, i18n.T("certgate TLS report"))
	fmt.Fprintf(&b, "**%s:** `%s` | %s | %s | `%s`\n\n", i18n.T("Target"), mdCode(rep.Target), ScopeText(rep), DataText(rep), FormatDuration(rep.Duration()))
	for _, n := range rep.Notes {
		fmt.Fprintf(&b, "%s\n\n", mdText(n))
	}
	if g := gates.Severity; g.Enabled {
		fmt.Fprintf(&b, "> `--fail-on %s`: %s\n\n", g.Threshold, mdText(g.Reason))
	} else if !g.Passed {
		fmt.Fprintf(&b, "> %s\n\n", mdText(g.Reason))
	}
	for _, l := range gates.Limits {
		mark := "✅"
		if !l.Passed {
			mark = "❌"
		}
		fmt.Fprintf(&b, "> %s `--%s %s`: %s\n\n", mark, l.Name, l.Limit, mdText(l.Actual))
	}

	rd := scanner.ComputeReadiness(rep)
	fmt.Fprintf(&b, "### %s: **%d/100** · %s %s\n\n> %s\n\n", i18n.T("Readiness"), rd.Score, verdictEmoji[rd.Verdict], rd.Verdict.Label(), mdText(rd.Reason))
	if days := Calendar(rep); len(days) > 0 {
		b.WriteString("### " + i18n.T("What breaks, and when") + "\n\n" + i18n.T("| Date | Where | Who sees an error | Why |") + "\n| :--- | :--- | :--- | :--- |\n")
		for _, d := range days {
			fmt.Fprintf(&b, "| **%s** | %s | %s | %s |\n", dayText(d), mdText(listed(d.Where, 5)), mdText(d.Who), mdText(d.Reason))
		}
		b.WriteString("\n")
	}
	if missing := NotChecked(rep); len(missing) > 0 {
		b.WriteString("### " + i18n.T("Not checked") + "\n\n")
		for _, m := range missing {
			mark := "⚠️"
			if !m.Counts {
				mark = "▫️"
			}
			fmt.Fprintf(&b, "- %s **%s**: %s. %s\n", mark, mdText(listed(m.Where, 5)), mdText(m.Reason), mdText(m.Fix))
		}
		b.WriteString("\n")
	}
	b.WriteString(i18n.T("| Category | Score | Findings |") + "\n| :--- | ---: | ---: |\n")
	for _, c := range rd.Categories {
		fmt.Fprintf(&b, "| %s | %d | %d |\n", c.Label, c.Score, c.Findings)
	}
	b.WriteString("\n")

	counts := rep.Counts()
	b.WriteString(i18n.T("| Critical | High | Medium | Low | Info |") + "\n| ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d |\n\n",
		counts[scanner.SeverityCritical], counts[scanner.SeverityHigh], counts[scanner.SeverityMedium],
		counts[scanner.SeverityLow], counts[scanner.SeverityInfo])

	if len(rep.Findings) == 0 {
		msg := "No issues found."
		if rd.Verdict != scanner.VerdictReady {
			msg = "No issues found in what was checked."
		}
		b.WriteString(i18n.T(msg) + "\n\n")
	} else {
		mdFindings(&b, rep)
	}

	if len(rep.Accepted) > 0 {
		fmt.Fprintf(&b, "<details><summary>%s (%d)</summary>\n\n", i18n.T("Accepted findings"), len(rep.Accepted))
		for _, a := range rep.Accepted {
			fmt.Fprintf(&b, "- %s · `%s` · `%s`: %s\n", mdText(a.Title), a.RuleID, mdCode(a.Location()), mdText(AcceptedWhy(a)))
		}
		b.WriteString("\n</details>\n\n")
	}
	if servers := Servers(rep); len(servers) > 0 {
		fmt.Fprintf(&b, "<details><summary>%s (%d)</summary>\n\n%s\n| :--- | :--- | :--- | :--- | ---: |\n", i18n.T("Servers"), len(servers), i18n.T("| Server | TLS | Certificate | Issuer | Expires in |"))
		for _, v := range servers {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n", mdCode(v.Name), v.Versions, v.Certificate.Key, mdText(v.Issuer), v.Expires)
		}
		b.WriteString("\n</details>\n\n")
	}
	b.WriteString("<sub>" + i18n.T(Disclaimer) + "</sub>\n")
	return b.String()
}

func mdFindings(b *strings.Builder, rep *scanner.Report) {
	groups := Groups(rep)
	b.WriteString("### " + i18n.T("Findings") + "\n\n" + i18n.T("| Severity | Finding | Where | Rule |") + "\n| :--- | :--- | :--- | :--- |\n")
	for _, g := range groups {
		title := mdText(g.Title)
		if rep.BaselineApplied && g.New {
			title += " **(" + i18n.T("NEW") + ")**"
		}
		if g.NeedsReview() {
			title += " ⚠️ *" + i18n.T("VERIFY") + "*"
		}
		fmt.Fprintf(b, "| %s %s | %s | %s | `%s` |\n", severityEmoji[g.Severity], g.Severity.Label(), title, mdText(listed(places(g.All), 3)), g.RuleID)
	}
	if rep.ToVerify() > 0 {
		b.WriteString("\n> ⚠️ " + i18n.T(reviewNote) + "\n")
	}
	b.WriteString("\n")
	for _, g := range groups {
		fmt.Fprintf(b, "<details><summary>%s %s</summary>\n\n%s\n\n", severityEmoji[g.Severity], mdText(g.Title), mdText(g.Description))
		for i, f := range g.All {
			if i == 20 {
				fmt.Fprintf(b, "- …%s\n", i18n.Tf(" and %d more", len(g.All)-i))
				break
			}
			fmt.Fprintf(b, "- `%s`: %s\n", mdCode(where(f)), mdText(f.Evidence))
		}
		fmt.Fprintf(b, "\n**%s** %s\n\n</details>\n", i18n.T("How to fix")+":", mdText(g.Remediation))
	}
	b.WriteString("\n")
}

// where is the server of a finding and what on it the finding is about.
func where(f scanner.Finding) string {
	if f.Subject != "" {
		return shortURL(f.URL) + " (" + f.Subject + ")"
	}
	return shortURL(f.URL)
}

func places(list []scanner.Finding) []string {
	var out []string
	for _, f := range list {
		if w := shortURL(f.URL); !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

func dayText(d Day) string {
	if d.Passed {
		return i18n.Tf("since %s", i18n.Date(d.Date))
	}
	return i18n.Date(d.Date)
}

// mdText escapes characters that would break a Markdown table or inject HTML,
// a link or an image.
func mdText(s string) string {
	return strings.NewReplacer("[", `\[`, "`", "\\`", "|", `\|`, "<", "&lt;", ">", "&gt;", "\n", " ").Replace(s)
}

// mdCode makes s safe inside a single-backtick code span within a table.
func mdCode(s string) string {
	return strings.NewReplacer("`", "'", "|", `\|`, "\n", " ").Replace(s)
}
