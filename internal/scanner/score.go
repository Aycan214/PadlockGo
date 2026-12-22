package scanner

import (
	"math"
	"slices"

	"github.com/Aycan214/padlockgo/internal/i18n"
)

// Category groups rules for the readiness score.
type Category string

const (
	CategoryCert     Category = "cert"
	CategoryTrust    Category = "trust"
	CategoryRenewal  Category = "renewal"
	CategoryProtocol Category = "protocol"
	CategoryCipher   Category = "cipher"
	CategoryHTTPS    Category = "https"
	CategoryDNS      Category = "dns"
	CategoryFleet    Category = "fleet"
)

// AllCategories lists categories in display order.
var AllCategories = []Category{CategoryCert, CategoryTrust, CategoryRenewal, CategoryProtocol, CategoryCipher, CategoryHTTPS, CategoryDNS, CategoryFleet}

// Label is the human-readable category name.
func (c Category) Label() string { return i18n.T(categoryName[c]) }

// Name is the untranslated category name.
func (c Category) Name() string { return categoryName[c] }

var categoryName = map[Category]string{
	CategoryCert:     "Certificate",
	CategoryTrust:    "Chain & browser trust",
	CategoryRenewal:  "Renewal",
	CategoryProtocol: "Protocol versions",
	CategoryCipher:   "Ciphers & key exchange",
	CategoryHTTPS:    "HTTPS & HSTS",
	CategoryDNS:      "DNS & issuance",
	CategoryFleet:    "Consistency across servers",
}

// Weights are normalised over the categories that were checked. A certificate
// that browsers reject takes the site down, so those come first.
var categoryWeight = map[Category]float64{
	CategoryCert:     0.20,
	CategoryTrust:    0.24,
	CategoryRenewal:  0.16,
	CategoryProtocol: 0.12,
	CategoryCipher:   0.10,
	CategoryHTTPS:    0.10,
	CategoryDNS:      0.04,
	CategoryFleet:    0.04,
}

var severityPenalty = map[Severity]int{
	SeverityCritical: 40,
	SeverityHigh:     20,
	SeverityMedium:   8,
	SeverityLow:      3,
	SeverityInfo:     0,
}

// Verdict is the go/no-go answer of a readiness assessment.
type Verdict string

const (
	VerdictReady      Verdict = "ready"
	VerdictNeedsWork  Verdict = "needs-work"
	VerdictNotReady   Verdict = "not-ready"
	VerdictIncomplete Verdict = "incomplete"
)

// Label is the uppercase verdict shown in reports.
func (v Verdict) Label() string {
	switch v {
	case VerdictReady:
		return i18n.T("READY")
	case VerdictNeedsWork:
		return i18n.T("NEEDS WORK")
	case VerdictNotReady:
		return i18n.T("NOT READY")
	default:
		return i18n.T("INCOMPLETE")
	}
}

// CategoryScore is the score of one category.
type CategoryScore struct {
	Category Category `json:"category"`
	Label    string   `json:"label"`
	Score    int      `json:"score"`
	Findings int      `json:"findings"`
}

// Readiness sums a report up.
type Readiness struct {
	Score      int             `json:"score"`
	Verdict    Verdict         `json:"verdict"`
	Reason     string          `json:"reason"`
	Categories []CategoryScore `json:"categories"`
}

// ComputeReadiness scores a report from 0 to 100, with vulngo's formula: each
// category starts at 100 and loses points per finding by severity, the total
// is the weighted average, a critical finding caps it at 39 and a high one at
// 69, and a finding that needs review costs half and caps nothing.
//
// Points are lost per server. A category is worth half its worst server and
// half the average of all, so one broken host among thirty stays visible and
// the same small issue on thirty hosts does not end in zero.
//
// It never says "ready" about something it did not see: a server that did
// not answer or a check that did not run makes the verdict "incomplete".
func ComputeReadiness(r *Report) Readiness {
	present := make(map[Category]bool)
	for _, c := range r.Checks {
		if c.Status == StatusOK || c.Status == StatusError {
			present[c.Category] = true
		}
	}
	penalty := make(map[Category]map[string]int)
	count := make(map[Category]int)
	critical, high := 0, 0
	for _, f := range r.Findings {
		present[f.Category] = true
		count[f.Category]++
		if penalty[f.Category] == nil {
			penalty[f.Category] = map[string]int{}
		}
		if f.NeedsReview() {
			penalty[f.Category][f.Host] += severityPenalty[f.Severity] / 2
			continue
		}
		penalty[f.Category][f.Host] += severityPenalty[f.Severity]
		switch f.Severity {
		case SeverityCritical:
			critical++
		case SeverityHigh:
			high++
		}
	}

	var out Readiness
	var total, weights float64
	for _, cat := range AllCategories {
		if !present[cat] {
			continue
		}
		worst, sum := 100, 0
		hosts := max(1, r.Coverage.Checked, len(penalty[cat]))
		for _, p := range penalty[cat] {
			s := max(0, 100-p)
			worst = min(worst, s)
			sum += s
		}
		sum += 100 * (hosts - len(penalty[cat]))
		s := int(math.Round((float64(worst) + float64(sum)/float64(hosts)) / 2))
		out.Categories = append(out.Categories, CategoryScore{Category: cat, Label: cat.Label(), Score: s, Findings: count[cat]})
		total += float64(s) * categoryWeight[cat]
		weights += categoryWeight[cat]
	}
	if weights > 0 {
		out.Score = int(math.Round(total / weights))
	}
	if len(penalty) > 0 && out.Score == 100 && slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Severity > SeverityInfo }) {
		out.Score = 99 // 100 is for a run without anything to do
	}
	if critical > 0 {
		out.Score = min(out.Score, 39)
	} else if high > 0 {
		out.Score = min(out.Score, 69)
	}

	gaps := len(r.Gaps())
	switch {
	case r.Interrupted:
		out.Verdict, out.Reason = VerdictIncomplete, i18n.T("the run was interrupted, so the score covers only part of the servers")
	case r.Coverage.Checked == 0:
		out.Score = 0
		out.Verdict, out.Reason = VerdictIncomplete, i18n.T("no server could be checked")
	case critical > 0:
		out.Verdict, out.Reason = VerdictNotReady, i18n.Tf("%d critical issue(s): visitors see errors or the connection is not safe", critical)
	case gaps > 0:
		out.Verdict, out.Reason = VerdictIncomplete, i18n.Tf("%d thing(s) could not be checked, so the score is not reliable", gaps)
	case out.Score < 50:
		out.Verdict, out.Reason = VerdictNotReady, i18n.T("too many issues")
	case high > 0:
		out.Verdict, out.Reason = VerdictNeedsWork, i18n.Tf("%d high-severity issue(s) should be fixed", high)
	case out.Score < 80:
		out.Verdict, out.Reason = VerdictNeedsWork, i18n.T("several medium/low issues to clean up")
	default:
		out.Verdict, out.Reason = VerdictReady, i18n.T("no blocking issues found by the selected checks")
	}
	return out
}
