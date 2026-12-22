package scanner

import (
	"strings"
	"testing"
	"time"
)

func report(findings ...Finding) *Report {
	r := &Report{Coverage: Coverage{Hosts: 1, Checked: 1}, Findings: findings}
	for _, c := range AllCategories {
		r.Checks = append(r.Checks, CheckResult{ID: string(c), Category: c, Status: StatusOK})
	}
	return r
}

func finding(sev Severity, cat Category, conf Confidence, host string) Finding {
	f := NewFinding(Rule{ID: string(cat) + ".x", Category: cat, Severity: sev}, "https://"+host+":443", host, "", "")
	f.Confidence = conf
	return f
}

func TestReadiness(t *testing.T) {
	critical := finding(SeverityCritical, CategoryCert, ConfidenceConfirmed, "a")
	high := finding(SeverityHigh, CategoryCert, ConfidenceConfirmed, "a")
	review := finding(SeverityCritical, CategoryDNS, ConfidenceReview, "a")
	gap := func(counts bool) func(*Report) {
		return func(r *Report) { r.Coverage.NotChecked = []NotChecked{{Host: "b", Counts: counts}} }
	}
	for name, tc := range map[string]struct {
		rep     *Report
		change  func(*Report)
		verdict Verdict
		score   int
	}{
		"clean":              {rep: report(), verdict: VerdictReady, score: 100},
		"critical caps":      {rep: report(critical), verdict: VerdictNotReady, score: 39},
		"high caps":          {rep: report(high), verdict: VerdictNeedsWork, score: 69},
		"review is half":     {rep: report(review), verdict: VerdictReady, score: 99},
		"not checked":        {rep: report(), change: gap(true), verdict: VerdictIncomplete, score: 100},
		"guest is gone":      {rep: report(), change: gap(false), verdict: VerdictReady, score: 100},
		"critical beats gap": {rep: report(critical), change: gap(true), verdict: VerdictNotReady, score: 39},
		"nothing answered":   {rep: report(), change: func(r *Report) { r.Coverage.Checked = 0 }, verdict: VerdictIncomplete, score: 0},
		"interrupted":        {rep: report(), change: func(r *Report) { r.Interrupted = true }, verdict: VerdictIncomplete, score: 100},
	} {
		if tc.change != nil {
			tc.change(tc.rep)
		}
		if got := ComputeReadiness(tc.rep); got.Verdict != tc.verdict || got.Score != tc.score {
			t.Errorf("%s: %d %s, want %d %s", name, got.Score, got.Verdict, tc.score, tc.verdict)
		}
	}
}

// One broken host among thirty stays visible, and one small issue on all
// thirty does not end in zero.
func TestScorePerServer(t *testing.T) {
	score := func(n int, sev Severity) int {
		r := report()
		r.Coverage.Checked = 30
		for i := range n {
			r.Findings = append(r.Findings, finding(sev, CategoryCipher, ConfidenceConfirmed, string(rune('a'+i))))
		}
		for _, c := range ComputeReadiness(r).Categories {
			if c.Category == CategoryCipher {
				return c.Score
			}
		}
		return -1
	}
	if got := score(1, SeverityCritical); got != 79 {
		t.Errorf("one critical host of 30: %d", got)
	}
	if got := score(30, SeverityLow); got != 97 {
		t.Errorf("one low issue on all 30: %d", got)
	}
}

func TestGate(t *testing.T) {
	high := finding(SeverityHigh, CategoryCert, ConfidenceConfirmed, "a")
	review := finding(SeverityHigh, CategoryCert, ConfidenceReview, "b")
	if g := EvaluateGate(report(high, review), true, SeverityHigh); g.Passed || g.Blocking != 1 || g.Review != 1 {
		t.Errorf("%+v", g)
	}
	if g := EvaluateGate(report(high), true, SeverityCritical); !g.Passed {
		t.Errorf("%+v", g)
	}
	r := report()
	r.Coverage.NotChecked = []NotChecked{{Host: "a", Counts: true}}
	if g := EvaluateGate(r, true, SeverityHigh); g.Passed {
		t.Error("the gate passed although a server could not be checked")
	}
	r = report()
	r.Interrupted = true
	if g := EvaluateGate(r, false, SeverityHigh); g.Passed {
		t.Error("an interrupted run passed")
	}
	if (Gates{Severity: GateResult{Passed: true}, Limits: []Limit{{Passed: false}}}).Passed() {
		t.Error("a failed limit was ignored")
	}
}

func TestMinDays(t *testing.T) {
	r := report()
	if MinDays(r, 0).Passed {
		t.Error("passed without a certificate")
	}
	r.Endpoints = []Endpoint{{Host: "a", Certificate: &CertInfo{DaysLeft: 40}}, {Host: "b"}, {Host: "c", Certificate: &CertInfo{DaysLeft: 12}}}
	if l := MinDays(r, 12); !l.Passed || l.Actual != "12 day(s) left on c" {
		t.Errorf("%+v", l)
	}
	if MinDays(r, 13).Passed {
		t.Error("12 days passed a limit of 13")
	}
}

func TestBreaks(t *testing.T) {
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	a, b := finding(SeverityHigh, CategoryCert, "", "a"), finding(SeverityHigh, CategoryTrust, "", "b")
	a.BreaksOn, b.BreaksOn = now.AddDate(0, 3, 0), now.AddDate(0, 0, -1)
	r := report(a, b, finding(SeverityLow, CategoryDNS, "", "c"))
	r.StartedAt = now
	got := r.Breaks()
	if len(got) != 2 || got[0].Host != "b" || !got[0].Passed || got[1].Passed {
		t.Errorf("%+v", got)
	}
	r.At = now.AddDate(1, 0, 0)
	if !r.Breaks()[1].Passed {
		t.Error("--at was ignored")
	}
}

func TestBaseline(t *testing.T) {
	first := report(finding(SeverityHigh, CategoryCert, ConfidenceConfirmed, "a"))
	first.Finish()
	known := map[string]bool{first.Findings[0].Fingerprint: true}
	second := report(finding(SeverityHigh, CategoryCert, ConfidenceConfirmed, "a"), finding(SeverityHigh, CategoryCert, ConfidenceConfirmed, "b"))
	second.Finish()
	second.ApplyBaseline(known)
	if second.NewCount() != 1 {
		t.Errorf("%d new findings, want 1", second.NewCount())
	}
	if g := EvaluateGate(second, true, SeverityHigh); g.Blocking != 1 {
		t.Errorf("%+v", g)
	}
}

func TestSuppressions(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	r := report(finding(SeverityHigh, CategoryCert, "", "old.example.com"), finding(SeverityHigh, CategoryCert, "", "www.example.com"), finding(SeverityHigh, CategoryDNS, "", "a"))
	r.Finish()
	expired, unused := r.ApplySuppressions([]Suppression{
		{Rule: "cert.*", URL: "old.*"},
		{Rule: "cert.*", URL: "typo.example.com"},
		{Rule: "dns.x", Until: now.Add(-time.Hour)},
	}, now)
	if len(unused) != 1 || unused[0].URL != "typo.example.com" {
		t.Errorf("unused=%v", unused)
	}
	if len(expired) != 1 || len(r.Findings) != 2 || len(r.Accepted) != 1 || r.Checks[0].Findings != 1 {
		t.Errorf("expired=%v findings=%v accepted=%v", expired, r.Findings, r.Accepted)
	}
}

func TestIgnoredHost(t *testing.T) {
	for url, patterns := range map[string][]string{
		"https://www.example.com:443":  {"https://www.example.com", "https://www.example.com/", "https://www.example.com:443", "www.example.com", "WWW.example.com", "www.example.com:443", "*.example.com", "https://*.example.com"},
		"https://www.example.com:8443": {"https://www.example.com:8443", "www.example.com:8443", "www.example.com"},
		"smtp://mail.example.com:25":   {"smtp://mail.example.com:25", "mail.example.com", "smtp://*"},
	} {
		f := NewFinding(Rule{ID: "cert.expired"}, url, strings.Split(strings.Split(url, "://")[1], ":")[0], "", "")
		for _, p := range patterns {
			if !(Suppression{Rule: "cert.expired", URL: p}).matches(f) {
				t.Errorf("%s does not cover %s", p, url)
			}
		}
		for _, p := range []string{"example.com", "https://www.example.com:444", "https://ww.example.com"} {
			if (Suppression{Rule: "cert.expired", URL: p}).matches(f) {
				t.Errorf("%s covers %s", p, url)
			}
		}
	}
}

func TestSanitizeEvidence(t *testing.T) {
	if got := SanitizeEvidence("a\x1b[31m\n b\u202e"); got != "a[31m b" {
		t.Errorf("%q", got)
	}
}

// 100 says that there is nothing to do.
func TestFullScoreNeedsNoFindings(t *testing.T) {
	r := &Report{Coverage: Coverage{Hosts: 1, Checked: 1}}
	for _, c := range AllCategories {
		r.Checks = append(r.Checks, CheckResult{ID: string(c), Category: c, Status: StatusOK})
	}
	if got := ComputeReadiness(r).Score; got != 100 {
		t.Errorf("%d", got)
	}
	r.Findings = []Finding{NewFinding(Rule{ID: "dns.x", Category: CategoryDNS, Severity: SeverityInfo}, "u", "h", "", "")}
	if got := ComputeReadiness(r).Score; got != 100 {
		t.Errorf("a remark costs points: %d", got)
	}
	r.Findings = []Finding{NewFinding(Rule{ID: "dns.x", Category: CategoryDNS, Severity: SeverityLow}, "u", "h", "", "")}
	if got := ComputeReadiness(r).Score; got != 99 {
		t.Errorf("%d", got)
	}
}
