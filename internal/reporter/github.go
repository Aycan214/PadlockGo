package reporter

import (
	"fmt"
	"strings"

	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
)

// RenderGitHub writes workflow commands, which GitHub shows next to the lines
// of the pull request. It shows at most ten of each kind per step.
func RenderGitHub(rep *scanner.Report) []byte {
	const most = 10
	var b strings.Builder
	shown, hidden := map[string]int{}, 0
	for _, f := range rep.Findings { // the worst first
		kind := "notice"
		switch {
		case f.Severity >= scanner.SeverityHigh && !f.NeedsReview():
			kind = "error"
		case f.Severity >= scanner.SeverityMedium:
			kind = "warning"
		}
		if rep.BaselineApplied && !f.New {
			continue
		}
		if shown[kind]++; shown[kind] > most {
			hidden++
			continue
		}
		where := ""
		if f.File != "" {
			where = fmt.Sprintf("file=%s,line=%d,", property(f.File), max(1, f.Line))
		}
		title := f.Severity.Label() + " " + shortURL(f.URL) + ": " + f.Title + " (" + f.RuleID + ")"
		fmt.Fprintf(&b, "::%s %stitle=%s::%s\n", kind, where, property(title), message(strings.TrimSpace(f.Evidence+"\n"+f.Remediation)))
	}
	if hidden > 0 {
		fmt.Fprintf(&b, "::notice::%s\n", message(i18n.Tf("%d more finding(s) are in the report", hidden)))
	}
	for i, m := range NotChecked(rep) {
		if !m.Counts || i == most {
			break
		}
		fmt.Fprintf(&b, "::warning title=%s::%s\n", property(i18n.T("Not checked")+": "+listed(m.Where, 5)), message(m.Reason+"\n"+m.Fix))
	}
	return []byte(b.String())
}

func message(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

func property(s string) string {
	return strings.NewReplacer(":", "%3A", ",", "%2C").Replace(message(s))
}
