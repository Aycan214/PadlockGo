package reporter

import (
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
)

type junitSuites struct {
	XMLName  xml.Name     `xml:"testsuites"`
	Name     string       `xml:"name,attr"`
	Tests    int          `xml:"tests,attr"`
	Failures int          `xml:"failures,attr"`
	Errors   int          `xml:"errors,attr"`
	Time     string       `xml:"time,attr"`
	Suites   []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name      string      `xml:"name,attr"`
	Tests     int         `xml:"tests,attr"`
	Failures  int         `xml:"failures,attr"`
	Errors    int         `xml:"errors,attr"`
	Skipped   int         `xml:"skipped,attr"`
	Time      string      `xml:"time,attr"`
	Timestamp string      `xml:"timestamp,attr"`
	Cases     []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	Time      string        `xml:"time,attr"`
	Failure   *junitProblem `xml:"failure,omitempty"`
	Error     *junitProblem `xml:"error,omitempty"`
	Skipped   *junitSkipped `xml:"skipped,omitempty"`
}

type junitProblem struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

// RenderJUnit emits one test case per check. A check fails when it produced
// findings at or above the gate threshold (high when no gate is configured).
func RenderJUnit(rep *scanner.Report, gates scanner.Gates) ([]byte, error) {
	threshold := scanner.SeverityHigh
	if gates.Severity.Enabled {
		threshold = gates.Severity.Threshold
	}
	byCheck := make(map[string][]scanner.Finding)
	for _, f := range rep.Findings {
		if f.Severity >= threshold && (!rep.BaselineApplied || f.New) {
			byCheck[f.Check] = append(byCheck[f.Check], f)
		}
	}

	suite := junitSuite{
		Name:      "PadlockGo TLS checks",
		Time:      fmt.Sprintf("%.3f", rep.Duration().Seconds()),
		Timestamp: rep.StartedAt.UTC().Format(time.RFC3339),
	}
	for _, c := range rep.Checks {
		tc := junitCase{
			Name:      c.Name,
			Classname: "padlockgo." + c.ID,
			Time:      fmt.Sprintf("%.3f", float64(c.DurationMs)/1000),
		}
		switch {
		case c.Status == scanner.StatusError:
			suite.Errors++
			tc.Error = &junitProblem{Message: scanner.SanitizeEvidence(c.Error), Type: "CheckError"}
		case c.Status == scanner.StatusSkipped:
			suite.Skipped++
			tc.Skipped = &junitSkipped{Message: "could not run: " + c.Note}
		case c.Status == scanner.StatusNotApplicable:
			suite.Skipped++
			tc.Skipped = &junitSkipped{Message: "not applicable: " + c.Note}
		case len(byCheck[c.ID]) > 0:
			suite.Failures++
			var lines []string
			for _, f := range byCheck[c.ID] {
				lines = append(lines, fmt.Sprintf("[%s] %s (%s) at %s: %s", f.Severity.Label(), f.Title, f.RuleID, f.Location(), f.Evidence))
			}
			tc.Failure = &junitProblem{
				Message: fmt.Sprintf("%d finding(s) at or above %s", len(byCheck[c.ID]), threshold),
				Type:    "CertificateFinding",
				Body:    strings.Join(lines, "\n"),
			}
		}
		suite.Cases = append(suite.Cases, tc)
	}
	// What could not be checked must not look like a pass.
	for _, m := range rep.Gaps() {
		name := shortURL(m.URL)
		if m.What != "" {
			name += " (" + m.What + ")"
		}
		suite.Errors++
		suite.Cases = append(suite.Cases, junitCase{Name: name, Classname: "padlockgo.not-checked", Time: "0.000", Error: &junitProblem{Message: m.Reason, Type: "NotChecked", Body: m.Fix}})
	}
	for _, l := range gates.Limits {
		tc := junitCase{Name: "--" + l.Name + " " + l.Limit, Classname: "padlockgo.gate", Time: "0.000"}
		if !l.Passed {
			suite.Failures++
			tc.Failure = &junitProblem{Message: i18n.Tf("%s is %s, the limit is %s", l.Name, l.Actual, l.Limit), Type: "GateFailed"}
		}
		suite.Cases = append(suite.Cases, tc)
	}
	suite.Tests = len(suite.Cases)

	root := junitSuites{
		Name: "PadlockGo", Tests: suite.Tests, Failures: suite.Failures, Errors: suite.Errors,
		Time: suite.Time, Suites: []junitSuite{suite},
	}
	out, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(out, '\n')...), nil
}

type junitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
}
