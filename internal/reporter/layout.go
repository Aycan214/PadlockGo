package reporter

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
)

const defaultTermWidth = 80

// TerminalWidth returns the column width of f, falling back to $COLUMNS or 80.
func TerminalWidth(f *os.File) int {
	if f != nil {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
			return w
		}
	}
	if cols, err := strconv.Atoi(strings.TrimSpace(os.Getenv("COLUMNS"))); err == nil && cols > 0 {
		return cols
	}
	return defaultTermWidth
}

// ClampWidth keeps a box between minW and maxW and never wider than the terminal.
func ClampWidth(termW, maxW, minW int) int {
	w := min(maxW, termW-2)
	return max(w, minW)
}

// FormatDuration prints short durations in ms so fast checks don't show "0s".
func FormatDuration(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return "<1ms"
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	default:
		return d.Round(10 * time.Millisecond).String()
	}
}

// Truncate shortens s to at most n runes, adding "..." when cut.
func Truncate(s string, n int) string {
	r := []rune(s)
	if n <= 0 {
		return ""
	}
	if len(r) <= n {
		return s
	}
	if n <= 3 {
		return string(r[:n])
	}
	return string(r[:n-3]) + "..."
}

// ScopeText says how many servers were checked.
func ScopeText(rep *scanner.Report) string {
	c := rep.Coverage
	if c.Checked == c.Hosts {
		return i18n.Tf("%d server(s) checked", c.Checked)
	}
	return i18n.Tf("%d of %d server(s) checked", c.Checked, c.Hosts)
}

// SourcesText says where the host names came from, "" without a lookup.
func SourcesText(rep *scanner.Report) string {
	var out []string
	for _, s := range rep.Coverage.Sources {
		switch {
		case s.Status == "ok":
			out = append(out, i18n.Tf("%s: %d host(s)", s.Name, s.Names))
		case s.Note != "":
			out = append(out, s.Name+": "+i18n.T(s.Note))
		default:
			out = append(out, s.Name+": "+s.Status)
		}
	}
	return strings.Join(out, " • ")
}

// DataText names the age of the root stores and logs.
func DataText(rep *scanner.Report) string {
	return i18n.Tf("root stores and CT logs of %s", i18n.Date(rep.Data.BuiltAt))
}

// Group is one kind of finding with all the servers that have it, so that
// thirty hosts with the same issue read as one paragraph.
type Group struct {
	scanner.Finding
	All []scanner.Finding
}

// Groups joins findings that share title, severity, confidence and fix, in
// the order of the report.
func Groups(rep *scanner.Report) []Group {
	type key struct {
		rule, title, fix string
		sev              scanner.Severity
		conf             scanner.Confidence
		known            bool
	}
	var out []Group
	at := map[key]int{}
	for _, f := range rep.Findings {
		k := key{f.RuleID, f.Title, f.Remediation, f.Severity, f.Confidence, rep.BaselineApplied && !f.New}
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			out = append(out, Group{Finding: f})
		}
		out[i].All = append(out[i].All, f)
	}
	return out
}

// Day is a date on which something stops working, with everything that does.
type Day struct {
	Date   time.Time
	Reason string
	Who    string
	Where  []string
	Passed bool
}

// Calendar joins the breaks that share date, reason and clients.
func Calendar(rep *scanner.Report) []Day {
	var out []Day
	for _, b := range rep.Breaks() {
		who := strings.Join(b.Who, ", ")
		if n := len(out); n > 0 && out[n-1].Date.Equal(b.Date) && out[n-1].Reason == b.Reason && out[n-1].Who == who {
			if !slices.Contains(out[n-1].Where, shortURL(b.URL)) {
				out[n-1].Where = append(out[n-1].Where, shortURL(b.URL))
			}
			continue
		}
		out = append(out, Day{Date: b.Date, Reason: b.Reason, Who: who, Where: []string{shortURL(b.URL)}, Passed: b.Passed})
	}
	return out
}

// shortURL drops what goes without saying: https:// and :443.
func shortURL(u string) string {
	if s, ok := strings.CutPrefix(u, "https://"); ok {
		return strings.TrimSuffix(s, ":443")
	}
	return u
}

// listed joins the first n of s and says how many are left.
func listed(s []string, n int) string {
	if len(s) <= n {
		return strings.Join(s, ", ")
	}
	return strings.Join(s[:n], ", ") + i18n.Tf(" and %d more", len(s)-n)
}

// Server is one row of the server table.
type Server struct {
	scanner.Endpoint
	Name     string
	Versions string
	Key      string
	Expires  string
	Issuer   string
	Worst    scanner.Severity
	Issues   int
	Stores   []Store
}

// Store is what one vendor says about a server's certificate.
type Store struct {
	Name    string
	Trusted bool
	Until   string
	Reason  string
}

var storeNames = [][2]string{{"chrome", "Chrome"}, {"mozilla", "Firefox"}, {"apple", "Safari / Apple"}, {"microsoft", "Windows"}}

// Servers are the endpoints that answered, those with the worst findings
// first.
func Servers(rep *scanner.Report) []Server {
	var out []Server
	for _, e := range rep.Endpoints {
		s := Server{Endpoint: e, Name: shortURL(e.URL), Versions: versionList(e.Protocols)}
		if c := e.Certificate; c != nil {
			s.Key, s.Expires, s.Issuer = c.Key, i18n.Tf("%d day(s)", c.DaysLeft), commonName(c.Issuer)
			if c.DaysLeft < 0 {
				s.Expires = i18n.T("expired")
			}
		}
		for _, f := range rep.Findings {
			if f.URL == e.URL {
				s.Issues++
				s.Worst = max(s.Worst, f.Severity)
			}
		}
		if e.Certificate == nil {
			if s.Issues == 0 {
				continue // listed as not checked, or nothing is known about it
			}
			s.Versions = i18n.T("no TLS")
		}
		for _, n := range storeNames {
			if t, ok := e.Trust[n[0]]; ok {
				st := Store{Name: n[1], Trusted: t.Trusted, Reason: t.Reason}
				if !t.Until.IsZero() {
					st.Until = i18n.Date(t.Until)
				}
				s.Stores = append(s.Stores, st)
			}
		}
		out = append(out, s)
	}
	slices.SortStableFunc(out, func(a, b Server) int { return cmp.Compare(b.Worst, a.Worst) })
	return out
}

// Out are servers that the same programs can't connect to.
type Out struct {
	Where, Clients []string
}

// LeftOut names the programs that certainly can't connect, the newest first.
func LeftOut(rep *scanner.Report) []Out {
	var out []Out
	for _, s := range Servers(rep) {
		no := slices.DeleteFunc(slices.Clone(s.Clients), func(c scanner.Client) bool { return c.Connects != "no" })
		if len(no) == 0 {
			continue
		}
		slices.SortStableFunc(no, func(a, b scanner.Client) int { return cmp.Compare(b.Year, a.Year) })
		var names []string
		for _, c := range no {
			names = append(names, clientName(c))
		}
		i := slices.IndexFunc(out, func(o Out) bool { return slices.Equal(o.Clients, names) })
		if i < 0 {
			i, out = len(out), append(out, Out{Clients: names})
		}
		out[i].Where = append(out[i].Where, s.Name)
	}
	return out
}

// clientName adds the year to an old program, so nobody has to look up how
// much it matters.
func clientName(c scanner.Client) string {
	if c.Year >= 2020 || strings.Contains(c.Name, "(") {
		return c.Name
	}
	return fmt.Sprintf("%s (%d)", c.Name, c.Year)
}

// Connected counts the clients that can connect to the server.
func (s Server) Connected() int {
	n := 0
	for _, c := range s.Clients {
		if c.Connects == "yes" {
			n++
		}
	}
	return n
}

// versionList writes "SSL 3.0, TLS 1.0, 1.1"; a question mark stands behind a
// version that got no clear answer.
func versionList(protocols map[string]string) string {
	var out []string
	family := ""
	for _, v := range []string{"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"} {
		state := protocols[v]
		if state != "yes" && state != "unknown" {
			continue
		}
		f, number, _ := strings.Cut(v, " ")
		if f == family {
			v = number
		}
		family = f
		if state == "unknown" {
			v += "?"
		}
		out = append(out, v)
	}
	return strings.Join(out, ", ")
}

// nameParts splits "CN=a,O=b\, c" at the commas that are not escaped, and
// takes the escapes out (RFC 2253).
func nameParts(dn string) []string {
	out := []string{""}
	escaped := false
	for _, r := range dn {
		switch {
		case escaped:
			out[len(out)-1] += string(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == ',' || r == '+':
			out = append(out, "")
		default:
			out[len(out)-1] += string(r)
		}
	}
	return out
}

// commonName shortens "CN=R12,O=Let's Encrypt,C=US" to "Let's Encrypt R12".
func commonName(dn string) string {
	cn, o := "", ""
	for _, part := range nameParts(dn) {
		if v, ok := strings.CutPrefix(part, "CN="); ok && cn == "" {
			cn = v
		}
		if v, ok := strings.CutPrefix(part, "O="); ok && o == "" {
			o = v
		}
	}
	switch {
	case cn == "":
		return cmp.Or(o, dn)
	case strings.TrimSpace(o) == "" || strings.Contains(cn, strings.TrimRight(strings.Fields(o)[0], ",.")):
		return cn
	}
	return o + " " + cn
}

// Missing are the things that could not be checked, those that count first,
// and one line for every reason.
type Missing struct {
	scanner.NotChecked
	Where []string
}

// NotChecked groups the gaps by reason and fix.
func NotChecked(rep *scanner.Report) []Missing {
	var out []Missing
	at := map[string]int{}
	for _, counts := range []bool{true, false} {
		for _, n := range rep.Coverage.NotChecked {
			if n.Counts != counts {
				continue
			}
			where := shortURL(n.URL)
			if where == "" {
				where = n.Host
			}
			if n.What != "" {
				where += " (" + n.What + ")"
			}
			k := fmt.Sprint(counts, n.Reason, n.Fix)
			i, ok := at[k]
			if !ok {
				i = len(out)
				at[k] = i
				out = append(out, Missing{NotChecked: n})
			}
			out[i].Where = append(out[i].Where, where)
		}
	}
	return out
}

// AcceptedWhy says why a finding was accepted and where that is written.
func AcceptedWhy(a scanner.Accepted) string {
	reason := a.Reason
	if reason == "" {
		reason = i18n.T("no reason given")
	}
	return reason + " (.padlockgo.yml)"
}

// UnavailableGroup is a set of checks that could not run for the same reason.
type UnavailableGroup struct {
	IDs    []string
	Reason string
}

// UnavailableGroups groups the checks that could not run by reason, so they
// show one explanation and one fix.
func UnavailableGroups(rep *scanner.Report) []UnavailableGroup {
	var out []UnavailableGroup
	index := map[string]int{}
	for _, c := range rep.Unavailable() {
		i, ok := index[c.Note]
		if !ok {
			i = len(out)
			index[c.Note] = i
			out = append(out, UnavailableGroup{Reason: c.Note})
		}
		out[i].IDs = append(out[i].IDs, c.ID)
	}
	return out
}
