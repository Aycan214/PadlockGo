package scanner

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Aycan214/padlockgo/internal/i18n"
)

// CheckStatus is the outcome of running one check.
type CheckStatus string

const (
	StatusOK    CheckStatus = "ok"
	StatusError CheckStatus = "error"
	// StatusNotApplicable: it ran and there was nothing for it to check.
	StatusNotApplicable CheckStatus = "n/a"
	// StatusSkipped: it could not run; Note says why. The verdict is then
	// "incomplete".
	StatusSkipped CheckStatus = "skipped"
)

// CheckResult summarizes one check: the rules of one category.
type CheckResult struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Category   Category    `json:"category"`
	Status     CheckStatus `json:"status"`
	Error      string      `json:"error,omitempty"`
	Note       string      `json:"note,omitempty"`
	Findings   int         `json:"findings"`
	DurationMs int64       `json:"duration_ms"`
}

// NotChecked is something PadlockGo wanted to check and could not.
type NotChecked struct {
	Host string `json:"host"`
	URL  string `json:"url"`
	// What names the question; empty means the whole server.
	What   string `json:"what,omitempty"`
	Status string `json:"status"` // unreachable, no-tls, no-dns, failed, unknown
	Reason string `json:"reason"`
	Fix    string `json:"fix"`
	// Counts: it makes the verdict incomplete and fails the gate. A host that
	// was only found in public logs and doesn't answer is just listed.
	Counts bool `json:"counts"`
}

// Source is a service that was asked for host names.
type Source struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Names  int    `json:"names"`
	Note   string `json:"note,omitempty"`
}

// Coverage says what was checked and what was not. It is part of every
// report, so nothing is ever left out silently.
type Coverage struct {
	// Hosts is how many servers there were to check, Checked how many
	// answered with TLS.
	Hosts      int          `json:"hosts"`
	Checked    int          `json:"checked"`
	NotChecked []NotChecked `json:"not_checked"`
	// Retired are names from the logs that are no longer in DNS.
	Retired []string `json:"retired,omitempty"`
	// Wildcards are certificates like *.example.com; the hosts below them
	// can't be found in the logs.
	Wildcards []string `json:"wildcards,omitempty"`
	// Outside are other domains on the same certificates; not checked.
	Outside []string `json:"outside,omitempty"`
	Sources []Source `json:"sources"`
	// Connections is how many connections the whole run opened to servers.
	Connections int `json:"connections"`
}

// DataInfo says how old the root stores and CT logs are.
type DataInfo struct {
	BuiltAt time.Time `json:"built_at"`
	AgeDays int       `json:"age_days"`
	// Source is "built-in" or "padlockgo update".
	Source string `json:"source"`
}

// CertInfo describes a certificate.
type CertInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	Names     []string  `json:"names,omitempty"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	DaysLeft  int       `json:"days_left"`
	Key       string    `json:"key"` // "ECDSA P-256", "RSA 2048"
	SHA256    string    `json:"sha256"`
}

// StoreTrust is what one browser vendor says about the certificate.
type StoreTrust struct {
	Trusted bool `json:"trusted"`
	// Until is the day the vendor stops accepting it before it expires.
	Until  time.Time `json:"until,omitzero"`
	Reason string    `json:"reason,omitempty"`
}

// Client is one program in front of a server.
type Client struct {
	Name string `json:"name"`
	// Year is when it came out.
	Year     int    `json:"year"`
	Connects string `json:"connects"` // yes, no or unknown
	// Version is the TLS version they agree on.
	Version string `json:"version,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// Endpoint is one server that was looked at.
type Endpoint struct {
	URL       string   `json:"url"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	Origin    string   `json:"origin"` // given, ct, san or www
	Status    string   `json:"status"`
	Addresses []string `json:"addresses,omitempty"`
	// Protocols maps "TLS 1.2" to yes, no or unknown.
	Protocols map[string]string `json:"protocols,omitempty"`
	Ciphers   []string          `json:"ciphers,omitempty"`
	Groups    []string          `json:"groups,omitempty"`
	// Partial: there may be more ciphers and groups than these.
	Partial     bool                  `json:"partial,omitempty"`
	Certificate *CertInfo             `json:"certificate,omitempty"`
	Chain       []string              `json:"chain,omitempty"`
	Trust       map[string]StoreTrust `json:"trust,omitempty"`
	HSTS        string                `json:"hsts,omitempty"`
	// Clients says which programs can set up a connection. It is worked out
	// from the fields above; whether they trust the certificate is in Trust.
	Clients     []Client `json:"clients,omitempty"`
	Connections int      `json:"connections"`
}

// Break is a day on which visitors will start to see errors.
type Break struct {
	Date   time.Time `json:"date"`
	URL    string    `json:"url"`
	Host   string    `json:"host"`
	Who    []string  `json:"who"`
	Reason string    `json:"reason"`
	RuleID string    `json:"rule_id"`
	Passed bool      `json:"passed"` // it has already happened
}

// Report is the result of a run.
type Report struct {
	Target     string
	StartedAt  time.Time
	FinishedAt time.Time
	// At is the day the rules were applied for, zero for today (--at).
	At              time.Time
	Coverage        Coverage
	Data            DataInfo
	Endpoints       []Endpoint
	Checks          []CheckResult
	Findings        []Finding
	Rules           []Rule
	Interrupted     bool
	Accepted        []Accepted
	BaselineApplied bool
	// Notes are remarks about the run, such as an ignore entry that expired.
	Notes []string
}

// Now is the moment the rules looked at.
func (r *Report) Now() time.Time {
	if !r.At.IsZero() {
		return r.At
	}
	return r.StartedAt
}

// Gaps are the things that could not be checked and matter for the verdict.
func (r *Report) Gaps() []NotChecked {
	var out []NotChecked
	for _, n := range r.Coverage.NotChecked {
		if n.Counts {
			out = append(out, n)
		}
	}
	return out
}

// Breaks is the calendar of the days on which something stops working,
// soonest first.
func (r *Report) Breaks() []Break {
	var out []Break
	for _, f := range r.Findings {
		if !f.BreaksOn.IsZero() {
			out = append(out, Break{Date: f.BreaksOn, URL: f.URL, Host: f.Host, Who: f.Clients, Reason: f.Title, RuleID: f.RuleID, Passed: !f.BreaksOn.After(r.Now())})
		}
	}
	slices.SortStableFunc(out, func(a, b Break) int { return cmp.Or(a.Date.Compare(b.Date), cmp.Compare(a.URL, b.URL)) })
	return out
}

// Accepted is a finding that somebody decided to live with. It doesn't count,
// but it stays in the report with the reason, so the decision can be reviewed.
type Accepted struct {
	RuleID   string   `json:"rule_id"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	URL      string   `json:"url"`
	Reason   string   `json:"reason"`
	// Source is "config".
	Source string `json:"source"`
}

// Location is the server.
func (a Accepted) Location() string { return a.URL }

// Accept takes a finding out of the count.
func (r *Report) Accept(f Finding, reason, source string) {
	r.Accepted = append(r.Accepted, Accepted{RuleID: f.RuleID, Title: f.Title, Severity: f.Severity, URL: f.URL, Reason: reason, Source: source})
}

// Finish orders the findings (worst first, then by server) and gives every
// one its own fingerprint.
func (r *Report) Finish() {
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.URL, b.URL), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Subject, b.Subject))
	})
	distinctFingerprints(r.Findings)
	slices.SortStableFunc(r.Findings, func(a, b Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.Check]++
	}
	for i := range r.Checks {
		r.Checks[i].Findings = counts[r.Checks[i].ID]
	}
}

// Duration is the wall-clock time the run took.
func (r *Report) Duration() time.Duration {
	if r.FinishedAt.IsZero() {
		return 0
	}
	return r.FinishedAt.Sub(r.StartedAt)
}

// SeverityCounts holds the number of findings per severity.
type SeverityCounts [SeverityCritical + 1]int

// Total returns the number of findings.
func (c SeverityCounts) Total() int {
	n := 0
	for _, v := range c {
		n += v
	}
	return n
}

// Counts tallies findings per severity.
func (r *Report) Counts() SeverityCounts {
	var c SeverityCounts
	for _, f := range r.Findings {
		if f.Severity >= SeverityInfo && f.Severity <= SeverityCritical {
			c[f.Severity]++
		}
	}
	return c
}

// NewCount returns how many findings are not present in the baseline.
func (r *Report) NewCount() int {
	n := 0
	for _, f := range r.Findings {
		if f.New {
			n++
		}
	}
	return n
}

// ToVerify returns how many findings a person should check first.
func (r *Report) ToVerify() int {
	n := 0
	for _, f := range r.Findings {
		if f.NeedsReview() {
			n++
		}
	}
	return n
}

func (r *Report) withStatus(s CheckStatus) []CheckResult {
	var out []CheckResult
	for _, c := range r.Checks {
		if c.Status == s {
			out = append(out, c)
		}
	}
	return out
}

// FailedChecks returns the checks that ended with an error.
func (r *Report) FailedChecks() []CheckResult { return r.withStatus(StatusError) }

// Unavailable lists the checks that could not run.
func (r *Report) Unavailable() []CheckResult { return r.withStatus(StatusSkipped) }

// ApplyBaseline marks findings whose fingerprint appears in known as not new.
func (r *Report) ApplyBaseline(known map[string]bool) {
	if known == nil {
		return
	}
	r.BaselineApplied = true
	for i := range r.Findings {
		r.Findings[i].New = !known[r.Findings[i].Fingerprint]
	}
}

// GateResult is the CI/CD quality gate verdict.
type GateResult struct {
	Enabled   bool     `json:"enabled"`
	Threshold Severity `json:"threshold"`
	Passed    bool     `json:"passed"`
	// Blocking counts findings at or above the threshold (only new ones when a
	// baseline was applied).
	Blocking int `json:"blocking"`
	// Review counts findings at or above the threshold that need a person to
	// verify them; they don't fail the gate.
	Review int    `json:"review"`
	Reason string `json:"reason"`
}

// EvaluateGate decides whether the run passes --fail-on. It fails closed: an
// interrupted run or a server that could not be checked never passes, because
// a missing answer is not proof that a server is fine.
func EvaluateGate(r *Report, enabled bool, threshold Severity) GateResult {
	g := GateResult{Enabled: enabled, Threshold: threshold, Passed: true}
	for _, f := range r.Findings {
		if f.Severity >= threshold && (!r.BaselineApplied || f.New) {
			if f.NeedsReview() {
				g.Review++
				continue
			}
			g.Blocking++
		}
	}
	switch {
	case r.Interrupted:
		g.Passed = false
		g.Reason = i18n.T("the run was interrupted; results are incomplete")
	case !enabled:
		g.Reason = i18n.T("no gate configured (use --fail-on)")
	case g.Blocking > 0:
		g.Passed = false
		g.Reason = i18n.Tf("%d finding(s) at or above %s", g.Blocking, i18n.T(threshold.String()))
		if r.BaselineApplied {
			g.Reason = i18n.Tf("%d new finding(s) at or above %s", g.Blocking, i18n.T(threshold.String()))
		}
	case len(r.Gaps()) > 0:
		g.Passed = false
		g.Reason = i18n.Tf("%d thing(s) could not be checked; results are incomplete", len(r.Gaps()))
	default:
		g.Reason = i18n.Tf("no findings at or above %s", i18n.T(threshold.String()))
	}
	if g.Review > 0 && enabled {
		g.Reason += i18n.Tf(" (%d more to verify by hand; they don't fail the gate)", g.Review)
	}
	return g
}

// Limit is one threshold gate such as --min-days, in tensgo's format.
type Limit struct {
	Name   string `json:"name"`
	Limit  string `json:"limit"`
	Actual string `json:"actual"`
	Passed bool   `json:"passed"`
}

// MinDays evaluates --min-days: every certificate must be valid for at least
// that many more days. It does not pass if no certificate was seen.
func MinDays(r *Report, days int) Limit {
	l := Limit{Name: "min-days", Limit: fmt.Sprint(days), Actual: i18n.T("no certificate was seen")}
	least, seen := 0, false
	for _, e := range r.Endpoints {
		if c := e.Certificate; c != nil && (!seen || c.DaysLeft < least) {
			least, seen = c.DaysLeft, true
			l.Actual = i18n.Tf("%d day(s) left on %s", least, e.Host)
			l.Passed = least >= days
		}
	}
	return l
}

// Gates is every pass/fail decision of a run.
type Gates struct {
	Severity GateResult
	Limits   []Limit
}

// Enabled reports whether the user asked for any gate.
func (g Gates) Enabled() bool { return g.Severity.Enabled || len(g.Limits) > 0 }

// Passed reports whether all gates passed.
func (g Gates) Passed() bool {
	return g.Severity.Passed && !slices.ContainsFunc(g.Limits, func(l Limit) bool { return !l.Passed })
}

// Suppression accepts a known finding (from .padlockgo.yml) so it no longer
// appears, counts in the score or fails the gate.
type Suppression struct {
	// Rule is a rule ID, or a prefix ending in "*" such as "cipher.*".
	Rule string
	// URL optionally limits the suppression to servers matching this glob
	// ("*" matches anything).
	URL    string
	Reason string
	// Until makes the suppression expire (zero means it never does).
	Until time.Time
}

func (s Suppression) matches(f Finding) bool {
	if prefix, ok := strings.CutSuffix(s.Rule, "*"); ok {
		if !strings.HasPrefix(f.RuleID, prefix) {
			return false
		}
	} else if f.RuleID != s.Rule {
		return false
	}
	if s.URL == "" {
		return true
	}
	// People write a host the way they know it: with or without https://, the
	// usual port or a slash at the end.
	pattern := strings.TrimSuffix(strings.ToLower(s.URL), "/")
	usual := strings.TrimSuffix(f.URL, ":443")
	_, bare, _ := strings.Cut(f.URL, "://")
	for _, name := range []string{f.URL, f.Host, usual, bare} {
		if globMatch(pattern, strings.ToLower(name)) {
			return true
		}
	}
	return false
}

// globMatch matches s against a pattern in which "*" stands for any text.
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// ApplySuppressions removes accepted findings. Suppressions past their Until
// date are not applied; those and the ones that matched nothing are returned,
// so the caller can warn about them.
func (r *Report) ApplySuppressions(list []Suppression, now time.Time) (expired, unused []Suppression) {
	var active []Suppression
	for _, s := range list {
		if !s.Until.IsZero() && now.After(s.Until) {
			expired = append(expired, s)
			continue
		}
		active = append(active, s)
	}
	removed, used := map[string]int{}, map[int]bool{}
	r.Findings = slices.DeleteFunc(r.Findings, func(f Finding) bool {
		i := slices.IndexFunc(active, func(s Suppression) bool { return s.matches(f) })
		if i < 0 {
			return false
		}
		removed[f.Check]++
		used[i] = true
		r.Accept(f, active[i].Reason, "config")
		return true
	})
	for i := range r.Checks {
		r.Checks[i].Findings -= removed[r.Checks[i].ID]
	}
	for i, s := range active {
		if !used[i] {
			unused = append(unused, s)
		}
	}
	return expired, unused
}
