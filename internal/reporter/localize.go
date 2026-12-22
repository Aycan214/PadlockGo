package reporter

import (
	"strings"

	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
)

// Localize translates the report into the output language (--lang): rule
// texts, finding titles, descriptions and fixes, check names and notes.
// Evidence stays as it was found. A finding whose text a check wrote itself
// (not the rule's) keeps it, except a title that only adds to the rule's.
func Localize(rep *scanner.Report) {
	if rep == nil || i18n.Lang() == "en" {
		return
	}
	original := make(map[string]scanner.Rule, len(rep.Rules))
	for i, r := range rep.Rules {
		original[r.ID] = r
		if t, ok := i18n.Rule(r.ID); ok {
			rep.Rules[i].Title = or(t.Title, r.Title)
			rep.Rules[i].Description = or(t.Description, r.Description)
			rep.Rules[i].Remediation = or(t.Remediation, r.Remediation)
		}
	}
	for i := range rep.Findings {
		f := &rep.Findings[i]
		t, ok := i18n.Rule(f.RuleID)
		r, known := original[f.RuleID]
		if !ok || !known {
			continue
		}
		switch {
		case f.Title == r.Title:
			f.Title = or(t.Title, f.Title)
		case r.Title != "" && strings.HasPrefix(f.Title, r.Title) && t.Title != "":
			f.Title = t.Title + f.Title[len(r.Title):]
		}
		if f.Description == r.Description {
			f.Description = or(t.Description, f.Description)
		}
		if f.Remediation == r.Remediation {
			f.Remediation = or(t.Remediation, f.Remediation)
		}
	}
	for i := range rep.Accepted {
		if t, ok := i18n.Rule(rep.Accepted[i].RuleID); ok {
			rep.Accepted[i].Title = or(t.Title, rep.Accepted[i].Title)
		}
	}
	for i := range rep.Checks {
		c := &rep.Checks[i]
		c.Name = c.Category.Label()
	}
}

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
