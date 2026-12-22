package reporter

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/theme"
)

var (
	day      = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	expired  = scanner.Rule{ID: "cert.expired", Title: "Expired", Severity: scanner.SeverityCritical, Category: scanner.CategoryCert, Description: "d", Remediation: "renew", References: []string{"https://example.com/ref"}}
	missing  = scanner.Rule{ID: "https.hsts-missing", Title: "No HSTS", Severity: scanner.SeverityMedium, Category: scanner.CategoryHTTPS, Description: "d", Remediation: "add it"}
	leaves   = scanner.Rule{ID: "trust.p256-ca", Title: "P-256 CA", Severity: scanner.SeverityHigh, Category: scanner.CategoryTrust, Description: "d", Remediation: "reissue"}
	noGates  = scanner.Gates{Severity: scanner.GateResult{Passed: true}}
	allNames = []string{"json", "sarif", "markdown", "junit", "html", "gitlab", "github"}
)

// sample has every kind of thing a report can hold.
func sample() *scanner.Report {
	at := func(r scanner.Rule, host string) scanner.Finding {
		return scanner.NewFinding(r, "https://"+host+":443", host, "", "seen at "+host)
	}
	r := &scanner.Report{Target: "example.com", StartedAt: day.AddDate(0, 0, -60), FinishedAt: day.AddDate(0, 0, -60).Add(1500 * time.Millisecond), Rules: []scanner.Rule{expired, missing, leaves}}
	for _, c := range scanner.AllCategories {
		r.Checks = append(r.Checks, scanner.CheckResult{ID: string(c), Name: c.Label(), Category: c, Status: scanner.StatusOK})
	}
	for i := range 12 {
		r.Findings = append(r.Findings, at(missing, fmt.Sprintf("h%02d.example.com", i)))
	}
	bad := at(expired, "old.example.com")
	bad.BreaksOn, bad.Clients = r.StartedAt.AddDate(0, 0, -1), []string{"everyone"}
	bad.File, bad.Line = "hosts, a.txt", 7
	r.Findings = append(r.Findings, bad)
	for _, h := range []string{"a.example.com", "b.example.com"} {
		f := at(leaves, h)
		f.BreaksOn, f.Clients = day, []string{"Chrome", "Firefox"}
		r.Findings = append(r.Findings, f)
	}
	review := at(expired, "maybe.example.com")
	review.Confidence = scanner.ConfidenceReview
	r.Findings = append(r.Findings, review)
	r.Data = scanner.DataInfo{BuiltAt: r.StartedAt, Source: "built-in"}
	r.Coverage = scanner.Coverage{Hosts: 18, Checked: 16, Sources: []scanner.Source{{Name: "crt.sh", Status: "ok", Names: 17}}, NotChecked: []scanner.NotChecked{
		{Host: "x.example.com", URL: "https://x.example.com:443", Status: "failed", Reason: "no answer in time", Fix: "Try again.", Counts: true},
		{Host: "y.example.com", URL: "https://y.example.com:443", Status: "unreachable", Reason: "refused", Fix: "Nothing."},
	}}
	r.Finish()
	return r
}

func render(t *testing.T, format string, r *scanner.Report, g scanner.Gates) string {
	t.Helper()
	b, err := Render(format, r, g)
	if err != nil {
		t.Fatal(format, err)
	}
	return string(b)
}

func TestGitHub(t *testing.T) {
	out := render(t, "github", sample(), noGates)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	command := regexp.MustCompile(`^::(error|warning|notice)( [a-z]+=[^:,]*(,[a-z]+=[^:,]*)*)?::.+$`)
	count := map[string]int{}
	for _, l := range lines {
		m := command.FindStringSubmatch(l)
		if m == nil {
			t.Fatalf("GitHub can't read %q", l)
		}
		count[m[1]]++
	}
	// 3 errors; 12 + the one to verify = 13 warnings, 10 shown, and one for
	// what was not checked; a notice for the 3 that are hidden.
	if count["error"] != 3 || count["warning"] != 11 || count["notice"] != 1 || !strings.Contains(out, "::notice::3 more") {
		t.Errorf("%v\n%s", count, out)
	}
	if !strings.Contains(out, "file=hosts%2C a.txt,line=7,") || strings.Contains(out, "y.example.com") {
		t.Error(out)
	}
}

func TestGitLab(t *testing.T) {
	var issues []struct {
		Description, Fingerprint, Severity string
		Check                              string `json:"check_name"`
		Location                           struct {
			Path  string
			Lines struct{ Begin int }
		}
	}
	if err := json.Unmarshal([]byte(render(t, "gitlab", sample(), noGates)), &issues); err != nil || len(issues) != 16 {
		t.Fatal(err, len(issues))
	}
	seen := map[string]bool{}
	for _, i := range issues {
		if i.Description == "" || i.Fingerprint == "" || seen[i.Fingerprint] || i.Location.Path == "" || i.Location.Lines.Begin < 1 || !strings.Contains("blocker critical major minor info", i.Severity) {
			t.Errorf("%+v", i)
		}
		seen[i.Fingerprint] = true
	}
	if s := render(t, "gitlab", &scanner.Report{}, noGates); strings.TrimSpace(s) != "[]" {
		t.Errorf("an empty report: %q", s)
	}
}

func TestSARIF(t *testing.T) {
	var log sarifLog
	if err := json.Unmarshal([]byte(render(t, "sarif", sample(), noGates)), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if len(run.Results) != 16 || run.Invocations[0].ExecutionSuccessful {
		t.Errorf("%d results, successful %v", len(run.Results), run.Invocations[0].ExecutionSuccessful)
	}
	for _, r := range run.Results {
		loc := r.Locations[0].PhysicalLocation
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID || loc.Region.StartLine < 1 || strings.Contains(loc.ArtifactLocation.URI, " ") {
			t.Errorf("%+v", r)
		}
		if strings.Contains(r.Message.Text, "maybe.example.com") && r.Level != "note" {
			t.Errorf("a finding to verify blocks: %+v", r)
		}
	}
}

func TestJUnit(t *testing.T) {
	var doc junitSuites
	s := sample()
	limit := scanner.Limit{Name: "min-days", Limit: "14", Actual: "3 day(s)"}
	if err := xml.Unmarshal([]byte(render(t, "junit", s, scanner.Gates{Limits: []scanner.Limit{limit}})), &doc); err != nil {
		t.Fatal(err)
	}
	// cert and trust fail, and the gate; the server that gave no answer is an
	// error.
	if doc.Failures != 3 || doc.Errors != 1 || doc.Tests != len(s.Checks)+2 || len(doc.Suites[0].Cases) != doc.Tests {
		t.Errorf("%+v", doc)
	}
}

func TestJSON(t *testing.T) {
	var doc struct {
		Summary struct{ Total, Hosts int }
		Breaks  []struct {
			Date   time.Time
			Host   string
			Passed bool
		}
		Findings []map[string]any
		Gates    []any
	}
	out := render(t, "json", sample(), noGates)
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary.Total != 16 || doc.Summary.Hosts != 18 || len(doc.Breaks) != 3 || !doc.Breaks[0].Passed || doc.Breaks[1].Passed || !doc.Breaks[1].Date.Equal(day) || doc.Gates == nil {
		t.Errorf("%+v", doc)
	}
	for _, key := range []string{"rule_id", "check", "category", "title", "severity", "url", "evidence", "description", "remediation", "fingerprint", "new", "confidence", "host"} {
		if _, ok := doc.Findings[0][key]; !ok {
			t.Errorf("%s is missing: other Larch tools read it", key)
		}
	}
	if strings.Contains(out, "0001-01-01") {
		t.Error("an empty date is in the report")
	}
	p := filepath.Join(t.TempDir(), "r.json")
	os.WriteFile(p, []byte(out), 0o600)
	known, err := LoadBaseline(p)
	if err != nil || len(known) != 16 {
		t.Errorf("%d %v", len(known), err)
	}
	r := sample()
	r.ApplyBaseline(known)
	if r.NewCount() != 0 || strings.Contains(render(t, "github", r, noGates), "::error") {
		t.Errorf("%d new", r.NewCount())
	}
}

func TestMarkdown(t *testing.T) {
	out := render(t, "markdown", sample(), noGates)
	for _, want := range []string{"15 Mar 2027", "a.example.com, b.example.com", "since 13 Jan 2027", "h00.example.com, h01.example.com, h02.example.com and 9 more", "x.example.com", "VERIFY"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing", want)
		}
	}
	// Every table row has as many cells as its header.
	cells, inTable := 0, false
	for _, l := range strings.Split(out, "\n") {
		if !strings.HasPrefix(l, "|") {
			inTable = false
			continue
		}
		n := strings.Count(strings.ReplaceAll(l, `\|`, ""), "|")
		if !inTable {
			cells, inTable = n, true
		} else if n != cells {
			t.Errorf("broken table row %q", l)
		}
	}
}

func TestHTML(t *testing.T) {
	out := render(t, "html", sample(), noGates)
	// One file without anything from outside.
	if m := regexp.MustCompile(`(?i)(src|href)="(https?:)?//[^"]*"|@import|url\(`).FindAllString(out, -1); len(m) > 0 {
		for _, l := range m {
			if !strings.HasPrefix(l, `href="https://example.com/ref`) && !strings.HasPrefix(l, `href="https://github.com/`) {
				t.Errorf("loads or links %s", l)
			}
		}
	}
	for _, want := range []string{"old.example.com", "15 Mar 2027", "x.example.com", "no answer in time"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing", want)
		}
	}
}

// Twelve closed rows with the same title are of no use without the host.
func TestHTMLRowsNameTheServer(t *testing.T) {
	r := sample()
	row := regexp.MustCompile(`(?s)<details class="finding".*?</summary>`)
	for i, s := range row.FindAllString(render(t, "html", r, noGates), -1) {
		if !strings.Contains(s, where(r.Findings[i])) {
			t.Errorf("row %d does not name %s", i, where(r.Findings[i]))
		}
	}
	r.Findings = r.Findings[:1]
	for _, s := range row.FindAllString(render(t, "html", r, noGates), -1) {
		if strings.Contains(s, where(r.Findings[0])) {
			t.Error("with one server the name in every row is noise")
		}
	}
}

// A server without TLS has no certificate, but it was checked and has a
// finding: it must not be missing from the list.
func TestServerWithoutTLSIsListed(t *testing.T) {
	r := sample()
	r.Endpoints = append(r.Endpoints,
		scanner.Endpoint{URL: "smtp://mx.example.com:25", Host: "mx.example.com", Port: 25, Status: "no-tls"},
		scanner.Endpoint{URL: "https://gone.example.com:443", Host: "gone.example.com", Port: 443, Status: "unreachable"})
	r.Findings = append(r.Findings, scanner.Finding{RuleID: "protocol.no-starttls", Title: "The service has no encryption", Host: "mx.example.com", URL: "smtp://mx.example.com:25", Severity: scanner.SeverityHigh, Category: scanner.CategoryProtocol, Confidence: scanner.ConfidenceConfirmed})
	var names []string
	for _, s := range Servers(r) {
		names = append(names, s.Name+" "+s.Versions)
	}
	list := strings.Join(names, "; ")
	if !strings.Contains(list, "mx.example.com:25 no TLS") || strings.Contains(list, "gone") {
		t.Error(list)
	}
	var term bytes.Buffer
	RenderTerminal(&term, theme.New(lipgloss.NewRenderer(&term)), r, noGates, TerminalOptions{Width: 100})
	for f, out := range map[string]string{"terminal": term.String(), "html": render(t, "html", r, noGates), "markdown": render(t, "markdown", r, noGates)} {
		if !strings.Contains(out, "no TLS") {
			t.Errorf("%s does not list it", f)
		}
	}
}

// Two servers with the same reason share a paragraph, but are two.
func TestHTMLCountsWhatIsMissing(t *testing.T) {
	r := sample()
	r.Coverage.NotChecked = nil
	for _, h := range []string{"a.example.com", "b.example.com"} {
		r.Coverage.NotChecked = append(r.Coverage.NotChecked, scanner.NotChecked{Host: h, Status: "unreachable", Reason: "no answer", Fix: "Start it.", Counts: true})
	}
	if out := render(t, "html", r, noGates); !strings.Contains(out, "Not checked (2)") {
		t.Error("the heading does not count both servers")
	}
}

// On a narrow terminal the issuer gives way, not the name of the server.
func TestServerNamesStayWhole(t *testing.T) {
	r := sample()
	r.Endpoints = []scanner.Endpoint{{URL: "https://a-rather-long-name.example.com:443", Protocols: map[string]string{"SSL 3.0": "yes", "TLS 1.0": "yes", "TLS 1.2": "yes", "TLS 1.3": "yes"},
		Certificate: &scanner.CertInfo{Key: "ECDSA P-256", Issuer: "CN=GlobalSign RSA OV SSL CA 2018,O=GlobalSign", DaysLeft: 41}}}
	for _, width := range []int{80, 120} {
		var term bytes.Buffer
		RenderTerminal(&term, theme.New(lipgloss.NewRenderer(&term)), r, noGates, TerminalOptions{Width: width})
		_, list, _ := strings.Cut(term.String(), "Servers\n")
		list, _, _ = strings.Cut(list, "\n\n")
		if !strings.Contains(list, "a-rather-long-name.example.com ") {
			t.Errorf("%d columns:\n%s", width, list)
		}
		for l := range strings.Lines(list) {
			if n := lipgloss.Width(strings.TrimRight(l, " \n")); n > width {
				t.Errorf("%d columns wide: %s", n, l)
			}
		}
	}
}

// The terminal names only the clients that stay out, the current ones first,
// and servers with the same answer share a line. HTML and JSON have them all.
func TestClients(t *testing.T) {
	r := sample()
	server := func(host string, out ...string) scanner.Endpoint {
		e := scanner.Endpoint{URL: "https://" + host + ":443", Protocols: map[string]string{"TLS 1.2": "yes"}, Certificate: &scanner.CertInfo{Key: "RSA 2048", Issuer: "CN=x", DaysLeft: 41}}
		for _, c := range []scanner.Client{{Name: "Windows 7", Year: 2009}, {Name: "Windows 11", Year: 2021}, {Name: "Java 8 (2018)", Year: 2018}, {Name: "Safari", Year: 2019, Connects: "unknown", Reason: "not documented"}} {
			if c.Connects == "" {
				c.Connects, c.Version = "yes", "TLS 1.2"
				if slices.Contains(out, c.Name) {
					c.Connects, c.Version, c.Reason = "no", "", "no cipher in common"
				}
			}
			e.Clients = append(e.Clients, c)
		}
		return e
	}
	r.Endpoints = []scanner.Endpoint{server("a.example.com", "Windows 7", "Windows 11"), server("b.example.com"), server("c.example.com", "Windows 7", "Windows 11"), server("d.example.com", "Java 8 (2018)")}
	var term bytes.Buffer
	RenderTerminal(&term, theme.New(lipgloss.NewRenderer(&term)), r, noGates, TerminalOptions{Width: 120})
	tail := regexp.MustCompile(` +\n`)
	text := tail.ReplaceAllString(term.String(), "\n")
	for _, want := range []string{"Who can't connect", "a.example.com, c.example.com: Windows 11, Windows 7 (2009)", "d.example.com: Java 8 (2018)\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	_, part, _ := strings.Cut(text, "Who can't connect\n")
	part, _, _ = strings.Cut(part, "\n\n")
	if strings.Contains(part, "b.example.com") || strings.Contains(part, "Safari") {
		t.Errorf("only what is certain belongs here:\n%s", text)
	}
	r.Endpoints = r.Endpoints[:1]
	term.Reset()
	RenderTerminal(&term, theme.New(lipgloss.NewRenderer(&term)), r, noGates, TerminalOptions{Width: 120})
	if !strings.Contains(tail.ReplaceAllString(term.String(), "\n"), "   Windows 11, Windows 7 (2009)\n") {
		t.Errorf("one server needs no name:\n%s", term.String())
	}
	page := render(t, "html", r, noGates)
	for _, want := range []string{"Windows 7", "no cipher in common", "Safari", "not documented", "1 of 4 clients can connect"} {
		if !strings.Contains(page, want) {
			t.Errorf("no %q in the page", want)
		}
	}
	if !strings.Contains(render(t, "json", r, noGates), `"connects": "unknown"`) {
		t.Error("the table is not in the JSON report")
	}
}

func TestVersionList(t *testing.T) {
	for want, in := range map[string]map[string]string{
		"SSL 2.0, 3.0, TLS 1.0, 1.2?": {"SSL 2.0": "yes", "SSL 3.0": "yes", "TLS 1.0": "yes", "TLS 1.1": "no", "TLS 1.2": "unknown"},
		"TLS 1.2, 1.3":                {"SSL 3.0": "no", "TLS 1.2": "yes", "TLS 1.3": "yes"},
		"":                            nil,
	} {
		if got := versionList(in); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestNoFindings(t *testing.T) {
	for _, f := range allNames {
		if out := render(t, f, &scanner.Report{StartedAt: day, FinishedAt: day}, noGates); f != "github" && len(bytes.TrimSpace([]byte(out))) == 0 {
			t.Errorf("%s is empty", f)
		}
	}
}

func TestCommonName(t *testing.T) {
	for in, want := range map[string]string{
		"CN=R12,O=Let's Encrypt,C=US":               "Let's Encrypt R12",
		`CN=DigiCert TLS CA,O=DigiCert\, Inc.,C=US`: "DigiCert TLS CA",
		`CN=G2,O=GoDaddy.com\, Inc.`:                "GoDaddy.com, Inc. G2",
		"O=Only":                                    "Only",
		"CN=x,O=\u00a0":                             "x",
		"":                                          "",
		`CN=odd\`:                                   "odd",
	} {
		if got := commonName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
