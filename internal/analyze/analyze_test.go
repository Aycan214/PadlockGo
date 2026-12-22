package analyze

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Aycan214/padlockgo/internal/certfile"
	"github.com/Aycan214/padlockgo/internal/discover"
	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/probe"
	"github.com/Aycan214/padlockgo/internal/rules"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/testpki"
)

var (
	now  = testpki.Now
	root = testpki.Root("Good Root", testpki.P384)
	ca   = root.CA("Good CA", testpki.P384)
)

// internet is a small one: names, servers, DNS and the CA's files.
type internet struct {
	t     *testing.T
	port  int // all servers share one port on different loopback addresses
	names map[string]string
	caa   map[string][]facts.CAA
	cname map[string]string
	files map[string][]byte
	logs  *discover.Result
	asked atomic.Int32
}

func newInternet(t *testing.T) *internet {
	return &internet{t: t, names: map[string]string{}, caa: map[string][]facts.CAA{"example.com": {{Tag: "issue", Value: "good.example"}}}, cname: map[string]string{}, files: map[string][]byte{}}
}

// serve starts a website for name.
func (n *internet) serve(name string, chain ...*testpki.Pair) {
	n.t.Helper()
	addr := netip.AddrFrom4([4]byte{127, 0, 0, byte(len(n.names) + 1)}).String()
	l, err := net.Listen("tcp", net.JoinHostPort(addr, itoa(n.port)))
	if err != nil {
		n.t.Skip("this system has only one loopback address: ", err)
	}
	n.port = l.Addr().(*net.TCPAddr).Port
	n.names[name] = addr
	var raw [][]byte
	for _, c := range chain {
		raw = append(raw, c.Cert.Raw)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: raw, PrivateKey: chain[0].Key}}, Time: func() time.Time { return now }}
	s := &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	})}
	go s.Serve(tls.NewListener(l, cfg))
	n.t.Cleanup(func() { s.Close() })
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

func (n *internet) CAA(_ context.Context, host string) ([]facts.CAA, string, error) {
	n.asked.Add(1)
	for name := host; name != ""; _, name, _ = strings.Cut(name, ".") {
		if r := n.caa[name]; r != nil {
			return r, name, nil
		}
	}
	return nil, "", nil
}

func (n *internet) CNAME(_ context.Context, host string) ([]string, bool, error) {
	n.asked.Add(1)
	if to := n.cname[host]; to != "" {
		return []string{to}, n.names[to] == "", nil
	}
	return nil, true, nil
}

func (n *internet) Exists(_ context.Context, host string) (bool, error) {
	n.asked.Add(1)
	return false, nil
}

func (n *internet) options(names ...string) Options {
	p := probe.New(2*time.Second, "test")
	p.PlainPort = 1
	p.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if a := n.names[host]; a != "" {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		return nil, &net.DNSError{IsNotFound: true}
	}
	b := testpki.Bundle(root)
	o := Options{Name: strings.Join(names, ", "), Prober: p, DNS: n, Data: b, Now: func() time.Time { return now },
		Skip: []string{"trust.ct"}, // the certificates here are in no log
		Get: func(_ context.Context, url string, _ int64) ([]byte, error) {
			n.asked.Add(1)
			if f := n.files[url]; f != nil {
				return f, nil
			}
			return nil, errors.New("HTTP 404")
		},
		Discover: func(context.Context, string, time.Time) *discover.Result {
			n.asked.Add(1)
			return n.logs
		}}
	for _, name := range names {
		o.Targets = append(o.Targets, facts.Target{Scheme: "https", Host: name, Port: n.port, Origin: facts.Given})
	}
	return o
}

func scan(t *testing.T, o Options) *scanner.Report {
	t.Helper()
	rep, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func ids(rep *scanner.Report) []string {
	var out []string
	for _, f := range rep.Findings {
		out = append(out, f.RuleID)
	}
	return out
}

func TestHealthy(t *testing.T) {
	n := newInternet(t)
	n.serve("www.example.com", ca.Leaf([]string{"www.example.com"}), ca)
	rep := scan(t, n.options("www.example.com"))
	if len(rep.Findings) > 0 || len(rep.Coverage.NotChecked) > 0 || rep.Coverage.Checked != 1 {
		t.Errorf("%v %+v", ids(rep), rep.Coverage)
	}
	if r := scanner.ComputeReadiness(rep); r.Score != 100 || r.Verdict != scanner.VerdictReady {
		t.Errorf("%+v", r)
	}
	e := rep.Endpoints[0]
	if e.Certificate == nil || e.Certificate.DaysLeft != 79 || e.Protocols["TLS 1.3"] != "yes" || len(e.Chain) != 3 || !e.Trust["chrome"].Trusted || e.HSTS == "" {
		t.Errorf("%+v", e)
	}
	if len(rep.Checks) != len(scanner.AllCategories) {
		t.Errorf("%+v", rep.Checks)
	}
	got := map[string]scanner.Client{}
	for _, c := range e.Clients {
		got[c.Name] = c
	}
	if c := got["Chrome 159"]; c.Connects != "yes" || c.Version != "TLS 1.3" || c.Reason != "" {
		t.Errorf("Chrome: %+v", c)
	}
	if c := got["Windows 7"]; c.Connects != "no" || c.Year != 2009 || !strings.Contains(c.Reason, "TLS 1.0") {
		t.Errorf("Windows 7: %+v", c)
	}
}

// The missing intermediate is fetched from the address in the certificate, so
// the finding can say what is wrong instead of "untrusted".
func TestIncompleteChain(t *testing.T) {
	n := newInternet(t)
	aia := func(c *x509.Certificate) { c.IssuingCertificateURL = []string{"http://ca.example/ca.crt"} }
	n.serve("www.example.com", ca.Leaf([]string{"www.example.com"}, aia))
	n.files["http://ca.example/ca.crt"] = ca.Cert.Raw
	rep := scan(t, n.options("www.example.com"))
	if got := ids(rep); !slices.Equal(got, []string{"trust.incomplete-chain"}) || !strings.Contains(rep.Findings[0].Evidence, "Good CA") {
		t.Errorf("%v %+v", got, rep.Findings)
	}
	// A wrong file at that address must not be believed.
	n.files["http://ca.example/ca.crt"] = testpki.Root("Good CA", testpki.P384).Cert.Raw
	if got := ids(scan(t, n.options("www.example.com"))); !slices.Equal(got, []string{"trust.untrusted"}) {
		t.Errorf("%v", got)
	}
}

// The name has two addresses and only the first one is in order. (Up to
// 71de369 the report said "ready" with 100 points.)
func TestSecondAddress(t *testing.T) {
	own := testpki.Root("Own CA", testpki.P384)
	for id, chain := range map[string][]*testpki.Pair{
		"cert.self-signed":       {testpki.SelfSigned([]string{"www.example.com"})},
		"trust.untrusted":        {own.Leaf([]string{"www.example.com"}), own},
		"trust.incomplete-chain": {ca.Leaf([]string{"www.example.com"}, func(c *x509.Certificate) { c.IssuingCertificateURL = []string{"http://ca.example/ca.crt"} })},
	} {
		n := newInternet(t)
		n.serve("www.example.com", ca.Leaf([]string{"www.example.com"}), ca)
		n.serve("second", chain...)
		n.files["http://ca.example/ca.crt"] = ca.Cert.Raw
		o := n.options("www.example.com")
		first, second := netip.MustParseAddr(n.names["www.example.com"]), netip.MustParseAddr(n.names["second"])
		o.Prober.Lookup = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{first, second}, nil }
		rep := scan(t, o)
		var got *scanner.Finding
		for i, f := range rep.Findings {
			if f.RuleID == id {
				got = &rep.Findings[i]
			} else if f.Severity > scanner.SeverityInfo {
				t.Errorf("%s: also %s %s", id, f.RuleID, f.Evidence)
			}
		}
		if got == nil || got.Severity != scanner.SeverityHigh || got.Subject != second.String() || !strings.Contains(got.Evidence, second.String()) {
			t.Errorf("%s: %+v", id, got)
		}
		if rep.Endpoints[0].Certificate.Issuer != ca.Cert.Subject.String() {
			t.Errorf("the server is shown with the other certificate: %+v", rep.Endpoints[0].Certificate)
		}
	}
}

func TestRevoked(t *testing.T) {
	n := newInternet(t)
	leaf := ca.Leaf([]string{"www.example.com"}, func(c *x509.Certificate) { c.CRLDistributionPoints = []string{"http://ca.example/crl"} })
	n.serve("www.example.com", leaf, ca)
	rep := scan(t, n.options("www.example.com"))
	if len(rep.Findings) > 0 || len(rep.Gaps()) != 1 || rep.Gaps()[0].What != "revocation" {
		t.Errorf("a list that is not there: %v %+v", ids(rep), rep.Gaps())
	}
	if g := scanner.EvaluateGate(rep, true, scanner.SeverityHigh); g.Passed {
		t.Error("the gate passed without the revocation list")
	}
	l := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.AddDate(0, 0, 7), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: leaf.Cert.SerialNumber, RevocationTime: now.Add(-time.Hour), ReasonCode: 1}}}
	n.files["http://ca.example/crl"], _ = x509.CreateRevocationList(rand.Reader, l, ca.Cert, ca.Key)
	if got := ids(scan(t, n.options("www.example.com"))); !slices.Equal(got, []string{"trust.revoked"}) {
		t.Errorf("%v", got)
	}
	o := n.options("www.example.com")
	o.Skip = append(o.Skip, "trust.revoked")
	delete(n.files, "http://ca.example/crl")
	if rep := scan(t, o); len(rep.Gaps()) > 0 {
		t.Errorf("a skipped rule still asks: %+v", rep.Gaps())
	}
}

func TestDiscovery(t *testing.T) {
	n := newInternet(t)
	n.serve("example.com", ca.Leaf([]string{"example.com", "san-only.example.com", "other.org"}), ca)
	n.serve("shop.example.com", ca.Leaf([]string{"shop.example.com"}, testpki.Until(now.Add(-testpki.Day), 90)), ca)
	n.serve("san-only.example.com", ca.Leaf([]string{"san-only.example.com"}), ca)
	n.cname["old.example.com"] = "gone.host.example"
	n.logs = &discover.Result{Hosts: []string{"example.com", "gone.example.com", "old.example.com", "shop.example.com"}, Outside: []string{"other.org"}, Wildcards: []string{"*.dev.example.com"},
		Sources: []discover.Source{{Name: "crt.sh", Status: "ok", Names: 4}}}
	o := n.options("example.com")
	o.Domains = []string{"example.com"}
	defer func(p int) { foundPort = p }(foundPort)
	foundPort = n.port // the servers here can't use 443
	rep := scan(t, o)
	c := rep.Coverage
	if !slices.Equal(c.Retired, []string{"gone.example.com"}) || !slices.Equal(c.Outside, []string{"other.org"}) || len(c.Sources) != 1 {
		t.Errorf("%+v", c)
	}
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[f.Host] += f.RuleID + " "
	}
	if got["shop.example.com"] != "cert.expired " || got["old.example.com"] != "dns.dangling-cname " || len(got) != 2 {
		t.Errorf("%v", got)
	}
	var hosts []string
	for _, e := range rep.Endpoints {
		hosts = append(hosts, e.Host+" "+e.Origin)
	}
	if !slices.Contains(hosts, "san-only.example.com san") || hosts[0] != "example.com given" {
		t.Errorf("%v", hosts)
	}
}

func TestMaxHosts(t *testing.T) {
	n := newInternet(t)
	n.serve("example.com", ca.Leaf([]string{"example.com"}), ca)
	n.logs = &discover.Result{Hosts: []string{"a.example.com", "b.example.com", "x.y.example.com"}, Sources: []discover.Source{{Name: "crt.sh", Status: "ok"}}}
	o := n.options("example.com")
	o.Domains, o.MaxHosts = []string{"example.com"}, 2
	rep := scan(t, o)
	if g := rep.Gaps(); len(g) != 1 || g[0].Status != "limit" || !strings.Contains(g[0].Reason, "3 more") {
		t.Errorf("%+v", g)
	}
}

// If no source answers, the result is incomplete and not "one host, all fine".
func TestDiscoveryFails(t *testing.T) {
	n := newInternet(t)
	n.serve("example.com", ca.Leaf([]string{"example.com"}), ca)
	n.logs = &discover.Result{Sources: []discover.Source{{Name: "crt.sh", Status: "failed", Note: "no answer in time"}}}
	o := n.options("example.com")
	o.Domains = []string{"example.com"}
	rep := scan(t, o)
	if r := scanner.ComputeReadiness(rep); r.Verdict != scanner.VerdictIncomplete || !strings.Contains(rep.Gaps()[0].Reason, "no answer in time") {
		t.Errorf("%+v %+v", r, rep.Gaps())
	}
}

func TestUnreachable(t *testing.T) {
	n := newInternet(t)
	n.serve("example.com", ca.Leaf([]string{"example.com"}), ca)
	n.names["down.example.com"] = "127.0.0.99"
	rep := scan(t, n.options("example.com", "down.example.com", "typo.example.com"))
	if len(rep.Gaps()) != 2 || rep.Coverage.Checked != 1 || rep.Coverage.Hosts != 3 {
		t.Errorf("%+v", rep.Coverage)
	}
	for _, g := range rep.Gaps() {
		if g.Reason == "" || g.Fix == "" {
			t.Errorf("%+v", g)
		}
	}
	// The same as found in the logs: listed, but the verdict stands.
	o := n.options("example.com", "down.example.com")
	o.Targets[1].Origin = facts.FromCT
	rep = scan(t, o)
	if len(rep.Gaps()) != 0 || len(rep.Coverage.NotChecked) != 1 {
		t.Errorf("%+v", rep.Coverage)
	}
	o.StrictHosts = true
	if rep = scan(t, o); len(rep.Gaps()) != 1 {
		t.Errorf("--strict-hosts: %+v", rep.Coverage)
	}
}

// A page behind outdated ciphers is not "maybe no website".
func TestWhyThePageIsMissing(t *testing.T) {
	for _, c := range []struct {
		hop    facts.Hop
		fix    string
		counts bool
		check  scanner.CheckStatus
	}{
		{facts.Hop{Err: "handshake failure", OldTLS: true}, "Fix the findings", true, scanner.StatusSkipped},
		{facts.Hop{Err: "no HTTP answer in time", NoConn: true}, "Run PadlockGo again", true, scanner.StatusSkipped},
		{facts.Hop{Err: "the answer is not HTTP", NotHTTP: true}, "If this is not a website", false, scanner.StatusNotApplicable},
	} {
		r := &run{Options: &Options{}, rep: &scanner.Report{}}
		h := &rules.Host{Endpoint: &facts.Endpoint{Status: facts.StatusOK, TLS: &facts.TLS{}, Target: facts.Target{Scheme: "https", Host: "example.com", Port: 443}}}
		h.Web = &facts.Web{Secure: []facts.Hop{c.hop}}
		r.hosts = []*rules.Host{h}
		r.coverage()
		gaps := r.rep.Coverage.NotChecked
		if len(gaps) != 1 || !strings.HasPrefix(gaps[0].Fix, c.fix) || gaps[0].Counts != c.counts || !strings.Contains(gaps[0].Reason, c.hop.Err) {
			t.Errorf("%+v: %+v", c.hop, gaps)
		}
		r.checks()
		for _, x := range r.rep.Checks {
			if x.Category == scanner.CategoryHTTPS && x.Status != c.check {
				t.Errorf("%+v: the HTTPS check is %s, want %s", c.hop, x.Status, c.check)
			}
		}
	}
}

// Port 80 sends visitors to HTTPS, and there nobody answers in time. That is
// "could not be checked", not "this site has no HTTPS". A closed port is.
func TestTimeoutIsNotMissingHTTPS(t *testing.T) {
	web := httptest.NewServer(http.RedirectHandler("https://example.com/", http.StatusMovedPermanently))
	defer web.Close()
	for name, tc := range map[string]struct {
		err      error
		findings []string
		gaps     int
	}{
		"silent":  {os.ErrDeadlineExceeded, nil, 1},
		"refused": {syscall.ECONNREFUSED, []string{"https.missing"}, 0},
	} {
		n := newInternet(t)
		n.names["example.com"] = "192.0.2.1"
		o := n.options("example.com")
		o.Targets[0].Port, o.Prober.PlainPort = 443, 80
		o.Prober.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasSuffix(addr, ":80") {
				return (&net.Dialer{}).DialContext(ctx, network, web.Listener.Addr().String())
			}
			return nil, &net.OpError{Op: "dial", Err: tc.err}
		}
		rep := scan(t, o)
		if got := ids(rep); !slices.Equal(got, tc.findings) || len(rep.Gaps()) != tc.gaps {
			t.Errorf("%s: %v, gaps %+v", name, got, rep.Gaps())
		}
	}
}

// A database is only checked on request, and the report says what that costs.
func TestDatabaseSaysWhatItCosts(t *testing.T) {
	n := newInternet(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "\x33\x00\x00\x00\x0a8.4.0\x00\x07\x00\x00\x00abcdefgh\x00\xff\xf7\x2d"+strings.Repeat("\x00", 28))
			c.Close()
		}
	}()
	n.names["db.example.com"], n.port = "127.0.0.1", l.Addr().(*net.TCPAddr).Port
	o := n.options("db.example.com")
	o.Targets[0].Scheme = "mysql"
	rep := scan(t, o)
	if !slices.Contains(ids(rep), "protocol.no-starttls") || !slices.ContainsFunc(rep.Notes, func(s string) bool {
		return strings.Contains(s, "max_connect_errors") && strings.Contains(s, "about 100 such runs")
	}) {
		t.Errorf("%v %q", ids(rep), rep.Notes)
	}
	if rep := scan(t, n.options("db.example.com")); slices.ContainsFunc(rep.Notes, func(s string) bool { return strings.Contains(s, "max_connect_errors") }) {
		t.Errorf("%q", rep.Notes)
	}
}

// What a slow server left open is a gap with a way out, never a good result.
func TestSlowServerIsIncomplete(t *testing.T) {
	n := newInternet(t)
	n.serve("www.example.com", ca.Leaf([]string{"www.example.com"}), ca)
	o := n.options("www.example.com")
	o.HostTimeout = 300 * time.Millisecond
	var conns atomic.Int32
	o.Prober.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if conns.Add(1) > 3 {
			<-ctx.Done()
			return nil, &net.OpError{Op: "dial", Err: ctx.Err()}
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	var steps []string
	o.Progress = func(s Step) { steps = append(steps, s.Stage+" "+s.Host) }
	rep := scan(t, o)
	if !slices.Equal(steps, []string{"start www.example.com", "check www.example.com", "done "}) {
		t.Errorf("%q", steps)
	}
	if v := scanner.ComputeReadiness(rep).Verdict; v != scanner.VerdictIncomplete {
		t.Errorf("verdict %s", v)
	}
	if scanner.EvaluateGate(rep, true, scanner.SeverityCritical).Passed {
		t.Error("the gate passed")
	}
	if len(rep.Gaps()) == 0 {
		t.Fatal("no gap")
	}
	for _, g := range rep.Gaps() {
		if !probe.TooSlow(g.Reason) || !strings.Contains(g.Fix, "--host-timeout") {
			t.Errorf("%+v", g)
		}
	}
}

func TestOfflineAsksNobody(t *testing.T) {
	n := newInternet(t)
	n.serve("example.com", ca.Leaf([]string{"example.com"}, func(c *x509.Certificate) {
		c.CRLDistributionPoints, c.IssuingCertificateURL = []string{"http://ca.example/crl"}, []string{"http://ca.example/ca.crt"}
	}))
	o := n.options("example.com")
	o.Offline, o.Domains = true, []string{"example.com"}
	rep := scan(t, o)
	if n.asked.Load() != 0 {
		t.Errorf("%d questions to the outside", n.asked.Load())
	}
	if len(rep.Notes) == 0 {
		t.Error("the report does not say what --offline leaves out")
	}
}

func TestAt(t *testing.T) {
	n := newInternet(t)
	n.serve("www.example.com", ca.Leaf([]string{"www.example.com"}), ca)
	o := n.options("www.example.com")
	o.At = now.AddDate(0, 0, 90)
	rep := scan(t, o)
	if got := ids(rep); !slices.Equal(got, []string{"cert.expired"}) {
		t.Errorf("%v", got)
	}
	if rep.Endpoints[0].Certificate.DaysLeft >= 0 {
		t.Errorf("%+v", rep.Endpoints[0].Certificate)
	}
}

func TestFile(t *testing.T) {
	leaf := ca.Leaf([]string{"www.example.com"})
	n := newInternet(t)
	o := n.options()
	o.Files = []certfile.File{{Path: "chain.pem", Certs: []*x509.Certificate{leaf.Cert}, KeyMismatch: true}}
	rep := scan(t, o)
	if got := ids(rep); !slices.Equal(got, []string{"cert.key-mismatch", "trust.untrusted"}) {
		t.Errorf("%v", got)
	}
	for _, c := range rep.Checks {
		if c.Category == scanner.CategoryProtocol && (c.Status != scanner.StatusNotApplicable || c.Note == "") {
			t.Errorf("%+v", c)
		}
	}
	if rep.Coverage.Checked != 1 || rep.Endpoints[0].URL != "chain.pem" {
		t.Errorf("%+v", rep.Coverage)
	}
}

// The language of the report must not decide about the result.
func TestLanguageChangesNoResult(t *testing.T) {
	defer i18n.SetLang("en")
	n := newInternet(t)
	n.serve("www.example.com", ca.Leaf([]string{"www.example.com"}), ca)
	n.serve("wrong.example.com", ca.Leaf([]string{"www.example.com"}))
	n.names["down.example.com"] = "127.0.0.200"
	n.talk("chat.example.com", "220 hello, this is something else\r\n")
	n.talk("silent.example.com", "")
	result := func(lang string) (out []string) {
		i18n.SetLang(lang)
		rep := scan(t, n.options("www.example.com", "wrong.example.com", "down.example.com", "chat.example.com", "silent.example.com"))
		for _, f := range rep.Findings {
			out = append(out, fmt.Sprint(f.RuleID, f.Host, f.Severity, f.Confidence))
		}
		for _, g := range rep.Coverage.NotChecked {
			out = append(out, fmt.Sprintf("%s %s %t", g.Host, g.Status, g.Counts))
		}
		slices.Sort(out)
		return append(out, fmt.Sprint(scanner.ComputeReadiness(rep).Score, scanner.ComputeReadiness(rep).Verdict))
	}
	en, tr := result("en"), result("tr")
	if !slices.Equal(en, tr) {
		t.Errorf("en: %q\ntr: %q", en, tr)
	}
	for _, want := range []string{"chat.example.com unknown false", "silent.example.com unknown true", "down.example.com unreachable true"} {
		if !slices.Contains(en, want) {
			t.Errorf("no %q in %q", want, en)
		}
	}
}

// talk starts a TLS server that says text and hangs up.
func (n *internet) talk(name, text string) {
	n.t.Helper()
	leaf := ca.Leaf([]string{name})
	addr := netip.AddrFrom4([4]byte{127, 0, 0, byte(len(n.names) + 1)}).String()
	l, err := tls.Listen("tcp", net.JoinHostPort(addr, itoa(n.port)), &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Cert.Raw, ca.Cert.Raw}, PrivateKey: leaf.Key}}})
	if err != nil {
		n.t.Skip(err)
	}
	n.names[name] = addr
	n.t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, text)
				io.CopyN(io.Discard, c, 1)
			}()
		}
	}()
}

func TestOnlyAndSkip(t *testing.T) {
	n := newInternet(t)
	n.serve("www.example.com", testpki.SelfSigned([]string{"other.example.com"}))
	o := n.options("www.example.com")
	o.Only = []string{"cert"}
	if got := ids(scan(t, o)); !slices.Equal(got, []string{"cert.name-mismatch", "cert.self-signed"}) {
		t.Errorf("%v", got)
	}
	o.Skip = []string{"cert.name*"}
	if got := ids(scan(t, o)); !slices.Equal(got, []string{"cert.self-signed"}) {
		t.Errorf("%v", got)
	}
}

func TestInterrupted(t *testing.T) {
	n := newInternet(t)
	n.serve("www.example.com", ca.Leaf([]string{"www.example.com"}), ca)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := Run(ctx, n.options("www.example.com"))
	if err != nil || !rep.Interrupted || scanner.EvaluateGate(rep, true, scanner.SeverityHigh).Passed {
		t.Errorf("%v %+v", err, rep)
	}
}

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                     "https://example.com:443 domain",
		" Example.COM. ":                  "https://example.com:443 domain",
		"example.co.uk":                   "https://example.co.uk:443 domain",
		"www.example.com":                 "https://www.example.com:443",
		"example.com:8443":                "https://example.com:8443",
		"https://example.com/shop?a=b":    "https://example.com:443",
		"http://example.com":              "https://example.com:443",
		"http://example.com:80/":          "https://example.com:443",
		"https://user:pw@example.com:444": "https://example.com:444",
		"example.com/path":                "https://example.com:443 domain",
		"smtp://mail.example.com":         "smtp://mail.example.com:25",
		"submission://mail.example.com":   "submission://mail.example.com:587",
		"postgresql://db.example.com":     "postgres://db.example.com:5432",
		"ldap://dc.example.com":           "ldap://dc.example.com:389",
		"rdp://office.example.com:3390":   "rdp://office.example.com:3390",
		"xmpp-server://chat.example.com":  "xmpp-server://chat.example.com:5269",
		"irc://irc.example.com":           "irc://irc.example.com:6667",
		"mysql://db.example.com":          "mysql://db.example.com:3306",
		"mariadb://db.example.com:3307":   "mysql://db.example.com:3307",
		"ircs://irc.example.com":          "tls://irc.example.com:6697",
		"imaps://mail.example.com":        "tls://mail.example.com:993",
		"ldaps://dc.example.com:3269":     "tls://dc.example.com:3269",
		"tls://example.com:993":           "tls://example.com:993",
		"müller.de":                       "https://xn--mller-kva.de:443 domain",
		"localhost":                       "https://localhost:443",
		"localhost:8443":                  "https://localhost:8443",
		"example.com:80":                  "https://example.com:443",
		"tls://example.com:80":            "tls://example.com:80",
		"192.0.2.1":                       "https://192.0.2.1:443",
		"192.0.2.1:8443":                  "https://192.0.2.1:8443",
		"[2001:db8::1]:8443":              "https://[2001:db8::1]:8443",
		"2001:db8::1":                     "https://[2001:db8::1]:443",
	} {
		got, domain, err := ParseTarget(in)
		s := got.URL()
		if domain {
			s += " domain"
		}
		if err != nil || s != want {
			t.Errorf("%q: %s, %v; want %s", in, s, err, want)
		}
	}
	for _, in := range []string{"", "  ", "*.example.com", "exa mple.com", "gopher://example.com", "db.example.com:3306", "https://db.example.com:3306", "tls://db.example.com:3306", "example.com:99999", "example.com:x", "https://", "a@b.com", "--fail"} {
		if got, _, err := ParseTarget(in); err == nil {
			t.Errorf("%q was accepted as %s", in, got.URL())
		}
	}
}
