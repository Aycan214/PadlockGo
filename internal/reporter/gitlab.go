package reporter

import (
	"encoding/json"

	"github.com/Aycan214/padlockgo/internal/scanner"
)

// RenderGitLab writes GitLab's Code Quality format, which merge requests show
// next to the lines.
func RenderGitLab(rep *scanner.Report) ([]byte, error) {
	type lines struct {
		Begin int `json:"begin"`
	}
	type location struct {
		Path  string `json:"path"`
		Lines lines  `json:"lines"`
	}
	type issue struct {
		Description string   `json:"description"`
		CheckName   string   `json:"check_name"`
		Fingerprint string   `json:"fingerprint"`
		Severity    string   `json:"severity"`
		Location    location `json:"location"`
	}
	severity := map[scanner.Severity]string{scanner.SeverityCritical: "blocker", scanner.SeverityHigh: "critical", scanner.SeverityMedium: "major", scanner.SeverityLow: "minor", scanner.SeverityInfo: "info"}
	out := []issue{} // GitLab wants a list, also an empty one
	for _, f := range rep.Findings {
		if rep.BaselineApplied && !f.New {
			continue
		}
		sev := severity[f.Severity]
		if f.NeedsReview() {
			sev = "info"
		}
		file, line := place(f)
		out = append(out, issue{shortURL(f.URL) + ": " + f.Title + ". " + f.Evidence, f.RuleID, f.Fingerprint, sev, location{file, lines{line}}})
	}
	data, err := json.MarshalIndent(out, "", "  ")
	return append(data, '\n'), err
}
