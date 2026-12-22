package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Rule describes one kind of issue PadlockGo can report.
type Rule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references,omitempty"`
	Category    Category `json:"category"`
}

// Finding is a single issue of one server. Fields shared with vulngo keep its
// names, so one parser reads the reports of every Larch tool.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Check    string   `json:"check"`
	Category Category `json:"category"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	// URL is the server, e.g. "https://www.example.com:443", or the path of a
	// certificate file.
	URL         string   `json:"url"`
	Evidence    string   `json:"evidence,omitempty"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references,omitempty"`
	// Fingerprint identifies the finding across runs, for baselines. It is
	// made of the rule, the server and the subject, never of a serial number
	// or a date, so a renewed certificate keeps it.
	Fingerprint string `json:"fingerprint"`
	// New is true unless the same fingerprint was present in the baseline.
	New        bool       `json:"new"`
	Confidence Confidence `json:"confidence"`

	Host string `json:"host"`
	// Subject is what the finding is about when a server can have several,
	// e.g. an IP address or "RSA certificate".
	Subject string `json:"subject,omitempty"`
	// BreaksOn is the day visitors will see an error, and Clients whose.
	BreaksOn time.Time `json:"breaks_on,omitzero"`
	Clients  []string  `json:"clients,omitempty"`
	// File and Line are where the user wrote the server down, if anywhere.
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
}

// Confidence is how certain a finding is.
type Confidence string

const (
	// ConfidenceConfirmed: certain from the server's own answer or the
	// certificate itself.
	ConfidenceConfirmed Confidence = "confirmed"
	// ConfidenceLikely: rests on outside data (CT logs, DNS, the CAs' CAA
	// table); usually real.
	ConfidenceLikely Confidence = "likely"
	// ConfidenceReview: PadlockGo could not see the whole picture. It does not
	// fail the gate, and an agent must not fix it without a person looking
	// first.
	ConfidenceReview Confidence = "review"
)

// NeedsReview reports whether a person should verify the finding before
// anyone changes the server because of it.
func (f Finding) NeedsReview() bool { return f.Confidence == ConfidenceReview }

// NewFinding creates a finding from rule for the server at url.
func NewFinding(rule Rule, url, host, subject, evidence string) Finding {
	return Finding{
		RuleID:      rule.ID,
		Check:       string(rule.Category),
		Category:    rule.Category,
		Title:       rule.Title,
		Severity:    rule.Severity,
		URL:         url,
		Evidence:    SanitizeEvidence(evidence),
		Description: rule.Description,
		Remediation: rule.Remediation,
		References:  rule.References,
		Fingerprint: fingerprint(rule.ID, url, subject),
		New:         true,
		Confidence:  ConfidenceConfirmed,
		Host:        host,
		Subject:     subject,
	}
}

// Location is the server, and the subject if there is one.
func (f Finding) Location() string {
	if f.Subject != "" {
		return f.URL + "  (" + f.Subject + ")"
	}
	return f.URL
}

func fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}

// distinctFingerprints numbers findings that share a fingerprint. Without it a baseline holding one of them would hide a
// second one added later.
func distinctFingerprints(findings []Finding) {
	seen := map[string]int{}
	for i := range findings {
		fp := findings[i].Fingerprint
		seen[fp]++
		if n := seen[fp]; n > 1 {
			findings[i].Fingerprint = fingerprint(fp, fmt.Sprint(n))
		}
	}
}

const maxEvidenceRunes = 400

// SanitizeEvidence makes text that came from a server safe to print in a
// terminal or report: it drops control characters (ANSI escapes could rewrite
// the terminal) and bidi overrides, collapses whitespace and limits length.
func SanitizeEvidence(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r), r == unicode.ReplacementChar:
			// dropped
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if runes := []rune(out); len(runes) > maxEvidenceRunes {
		out = string(runes[:maxEvidenceRunes-3]) + "..."
	}
	return out
}
