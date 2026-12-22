package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/padlockgo/internal/testpki"
)

// The command runs with the real clock, so these certificates do too.
func fresh(days int) testpki.Option {
	return testpki.Valid(time.Now().Add(-time.Hour), days)
}

type result struct {
	code        int
	out, stderr string
}

// padlockgo runs the command in an empty directory.
func padlockgo(t *testing.T, args ...string) result {
	t.Helper()
	read := func(f **os.File) func() string {
		old := *f
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		*f = w
		done := make(chan string)
		go func() { b, _ := io.ReadAll(r); done <- string(b) }()
		return func() string { w.Close(); *f = old; return <-done }
	}
	out, errs := read(&os.Stdout), read(&os.Stderr)
	code := run(args)
	return result{code, out(), errs()}
}

// site starts a website on 127.0.0.1 and returns its port and the CA's file.
func site(t *testing.T, leaf, ca *testpki.Pair, h http.HandlerFunc) (port, caFile string) {
	t.Helper()
	t.Chdir(t.TempDir())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Cert.Raw, ca.Cert.Raw}, PrivateKey: leaf.Key}}}
	s := &http.Server{Handler: h, ErrorLog: log.New(io.Discard, "", 0)}
	go s.Serve(tls.NewListener(l, cfg))
	t.Cleanup(func() { s.Close() })
	if err := os.WriteFile("ca.pem", testpki.PEM(ca), 0o600); err != nil {
		t.Fatal(err)
	}
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port, "ca.pem"
}

func hsts(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
}

func internalCA() *testpki.Pair {
	return testpki.Root("Internal CA", testpki.P384, testpki.Valid(time.Now().AddDate(-1, 0, 0), 3650))
}

func TestExitCodes(t *testing.T) {
	ca := internalCA()
	port, caFile := site(t, ca.Leaf([]string{"localhost"}, fresh(90)), ca, hsts)
	target := "localhost:" + port
	base := []string{target, "--offline", "--ca-file", caFile, "--fail-on", "low"}
	if r := padlockgo(t, base...); r.code != exitOK || !strings.Contains(r.out, "PASS") {
		t.Errorf("healthy: %+v", r)
	}
	for name, tc := range map[string]struct {
		args []string
		code int
		says string
	}{
		"untrusted":             {[]string{target, "--offline", "--fail-on", "high"}, exitGateFailed, "FAIL"},
		"no gate":               {[]string{target, "--offline"}, exitOK, "No browser trusts"},
		"flags first":           {[]string{"--offline", "--fail-on", "high", target}, exitGateFailed, "FAIL"},
		"min days":              {append(base, "--min-days", "91"), exitGateFailed, "min-days"},
		"min days, enough":      {append(base, "--min-days", "80"), exitOK, "min-days"},
		"later":                 {append(base, "--at", time.Now().AddDate(1, 0, 0).Format("2006-01-02")), exitGateFailed, "expired"},
		"nothing answers":       {[]string{"localhost:1", "--offline", "--timeout", "1s"}, exitError, "not a single server"},
		"one of two answers":    {append(base, "localhost:1"), exitGateFailed, "could not be checked"},
		"unknown flag":          {[]string{target, "--fial-on", "high"}, exitError, "fial-on"},
		"bad severity":          {[]string{target, "--fail-on", "hihg"}, exitError, "hihg"},
		"host timeout":          {append(base, "--host-timeout", "90s"), exitOK, "PASS"},
		"host timeout too low":  {[]string{target, "--host-timeout", "5s"}, exitError, "--host-timeout"},
		"bad day":               {[]string{target, "--at", "15.03.2027"}, exitError, "2027-03-15"},
		"unknown rule":          {[]string{target, "--skip", "cert.nothing"}, exitError, "cert.nothing"},
		"unknown format":        {[]string{target, "--output-format", "pdf"}, exitError, "pdf"},
		"no target":             {[]string{"--offline"}, exitError, "name a domain"},
		"no such file":          {[]string{"missing.pem"}, exitError, "missing.pem"},
		"key without file":      {[]string{target, "--key", "x"}, exitError, "--key"},
		"contradiction":         {[]string{target, "--discover", "--no-discover"}, exitError, "contradict"},
		"not a baseline":        {[]string{target, "--baseline", caFile}, exitError, "baseline"},
		"version":               {[]string{"version"}, exitOK, "PadlockGo"},
		"help":                  {[]string{"-h"}, exitOK, "Usage"},
		"rules":                 {[]string{"rules", "trust.p256-ca"}, exitOK, "P-256"},
		"no such rule":          {[]string{"rules", "x"}, exitError, `no rule "x"`},
		"rules help":            {[]string{"rules", "--help"}, exitOK, "Usage: padlockgo rules"},
		"discover help":         {[]string{"discover", "-h"}, exitOK, "Usage: padlockgo discover"},
		"update help":           {[]string{"update", "--help"}, exitOK, "Usage: padlockgo update"},
		"update with argument":  {[]string{"update", "now"}, exitError, "takes no arguments"},
		"install help":          {[]string{"install", "--help"}, exitOK, "Usage: padlockgo install"},
		"discover without name": {[]string{"discover"}, exitError, "usage"},
	} {
		if r := padlockgo(t, tc.args...); r.code != tc.code || !strings.Contains(r.out+r.stderr, tc.says) {
			t.Errorf("%s: exit %d, want %d and %q\n%s%s", name, r.code, tc.code, tc.says, r.out, r.stderr)
		}
	}
}

func TestBaselineAndIgnore(t *testing.T) {
	ca := internalCA()
	port, _ := site(t, ca.Leaf([]string{"localhost"}, fresh(90)), ca, hsts)
	target := "localhost:" + port
	if r := padlockgo(t, target, "--offline", "--output-format", "json", "--output-file", "old.json"); r.code != exitOK {
		t.Fatalf("%+v", r)
	}
	if r := padlockgo(t, target, "--offline", "--fail-on", "high", "--baseline", "old.json"); r.code != exitOK {
		t.Errorf("known findings fail the gate: %+v", r)
	}
	write := func(until string) {
		cfg := "targets:\n  - " + target + "   # the shop\noffline: true\nfail-on: high\nignore:\n  - rule: trust.*\n    reason: internal CA\n    until: " + until + "\n"
		if err := os.WriteFile(".padlockgo.yml", []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("2099-01-01")
	if r := padlockgo(t); r.code != exitOK || !strings.Contains(r.out, "ignored") {
		t.Errorf("ignored: %+v", r)
	}
	write("2020-01-01")
	if r := padlockgo(t); r.code != exitGateFailed || !strings.Contains(r.stderr, "expired on 1 Jan 2020") {
		t.Errorf("an ignore entry that ran out: %+v", r)
	}
	// The report points at the line where the host is written down.
	r := padlockgo(t, "--output-format", "gitlab", "--output-file", "-")
	var issues []struct {
		Location struct {
			Path  string
			Lines struct{ Begin int }
		}
	}
	if err := json.Unmarshal([]byte(r.out), &issues); err != nil || len(issues) == 0 || issues[0].Location.Path != ".padlockgo.yml" || issues[0].Location.Lines.Begin != 2 {
		t.Errorf("%v %+v", err, issues)
	}
}

// Whoever runs a server decides what is in its certificate and headers. None
// of it may reach a terminal, a web page or a CI log as anything but text.
func TestHostileServer(t *testing.T) {
	const evil = "\x1b[2J</script><script>alert(1)</script>\n::error::x|`![i](http://evil.example/)\u202e"
	ca := testpki.Root("CA", testpki.P384, fresh(3650), func(c *x509.Certificate) {
		c.Subject.CommonName, c.Subject.Organization = evil, []string{"\u00a0"}
	})
	leaf := ca.Leaf([]string{"other.example"}, fresh(500), func(c *x509.Certificate) {
		c.Subject.CommonName, c.Subject.Organization = evil, []string{"Foo, Inc."}
	})
	port, _ := site(t, leaf, ca, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", `max-age="</script><script>alert(1)</script>"`)
		w.Header().Set("Location", "http://evil.example/</script><script>alert(1)</script>")
		w.WriteHeader(302)
	})
	r := padlockgo(t, "localhost:"+port, "--offline", "--output-format", "json,sarif,markdown,junit,html,gitlab,github", "--output-dir", "out", "--badge", "out/badge.svg")
	if r.code != exitOK {
		t.Fatalf("%+v", r)
	}
	if strings.Contains(r.out, "\x1b[2J") || strings.Contains(r.out, "\u202e") || regexp.MustCompile(`(?m)^::error::x`).MatchString(r.out) {
		t.Errorf("the terminal: %q", r.out)
	}
	files, _ := filepath.Glob("out/*")
	if len(files) != 7 {
		t.Fatalf("%v", files)
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if bytes.ContainsAny(b, "\x1b\u202e") && bytes.Contains(b, []byte("\u202e")) || bytes.Contains(b, []byte("\x1b")) {
			t.Errorf("%s has control characters", f)
		}
		switch filepath.Ext(f) {
		case ".json", ".sarif":
			var v any
			if err := json.Unmarshal(b, &v); err != nil {
				t.Errorf("%s: %v", f, err)
			}
		case ".xml", ".svg":
			if err := xml.Unmarshal(b, new(struct{ XMLName xml.Name })); err != nil {
				t.Errorf("%s: %v", f, err)
			}
		case ".html":
			if bytes.Contains(b, []byte("alert(1)</script>")) || bytes.Contains(b, []byte("<script>alert")) {
				t.Errorf("%s: script injected", f)
			}
		case ".md":
			if bytes.Contains(b, []byte("<script>")) || regexp.MustCompile(`(^|[^\\])!\[i\]`).Match(b) {
				t.Errorf("%s: HTML or an image injected", f)
			}
		}
	}
}

// A report on stdout must be nothing but the report.
func TestStdoutIsClean(t *testing.T) {
	ca := internalCA()
	port, caFile := site(t, ca.Leaf([]string{"localhost"}, fresh(90)), ca, hsts)
	r := padlockgo(t, "localhost:"+port, "--offline", "--ca-file", caFile, "--output-format", "json", "--output-file", "-")
	var rep struct {
		Endpoints []struct{ Status string }
		Coverage  struct{ Checked int }
	}
	if err := json.Unmarshal([]byte(r.out), &rep); err != nil || rep.Coverage.Checked != 1 || rep.Endpoints[0].Status != "ok" {
		t.Errorf("%v\n%s", err, r.out)
	}
}

// The key next to the certificate is compared and never shown.
func TestCertificateFile(t *testing.T) {
	t.Chdir(t.TempDir())
	ca := internalCA()
	a, b := ca.Leaf([]string{"localhost"}, fresh(90)), ca.Leaf([]string{"localhost"}, fresh(90))
	os.WriteFile("ca.pem", testpki.PEM(ca), 0o600)
	os.WriteFile("a.pem", testpki.PEM(a, ca), 0o600)
	os.WriteFile("a.key", a.KeyPEM(), 0o600)
	os.WriteFile("b.key", b.KeyPEM(), 0o600)
	args := []string{"a.pem", "--offline", "--ca-file", "ca.pem", "--fail-on", "low", "--key"}
	if r := padlockgo(t, append(args, "a.key")...); r.code != exitOK {
		t.Errorf("%+v", r)
	}
	r := padlockgo(t, append(args, "b.key")...)
	secret := strings.Split(string(b.KeyPEM()), "\n")[1]
	if r.code != exitGateFailed || !strings.Contains(r.out, "cert.key-mismatch") || strings.Contains(r.out+r.stderr, secret[:20]) {
		t.Errorf("%+v", r)
	}
}

func TestStepSummary(t *testing.T) {
	ca := internalCA()
	port, _ := site(t, ca.Leaf([]string{"localhost"}, fresh(90)), ca, hsts)
	t.Setenv("GITHUB_STEP_SUMMARY", filepath.Join(t.TempDir(), "s.md"))
	padlockgo(t, "localhost:"+port, "--offline")
	if b, _ := os.ReadFile(os.Getenv("GITHUB_STEP_SUMMARY")); !bytes.Contains(b, []byte("PadlockGo TLS report")) {
		t.Errorf("%s", b)
	}
}

func TestParseConfig(t *testing.T) {
	cfg, err := parseConfig([]byte("---\r\n# hosts\r\ntargets: [example.com, 'www.example.org']\r\nfail-on: \"high\" # gate\r\nmin-days: 14\r\nskip:\r\n- cipher.*\r\nignore:\r\n- rule: cert.expired\r\n  url: https://old.example.com\r\n  reason: 'goes away # soon'\r\n"))
	if err != nil || len(cfg.lists["targets"]) != 2 || cfg.targetLines[1] != 3 || cfg.values["fail-on"] != "high" || cfg.lists["skip"][0] != "cipher.*" || len(cfg.ignore) != 1 || cfg.ignore[0].Reason != "goes away # soon" {
		t.Errorf("%+v %v", cfg, err)
	}
	for bad, says := range map[string]string{
		"fial-on: high":          "fial-on",
		"fail-on:":               "needs a value",
		"ignore:\n  - rule: x":   "reason",
		"ignore:\n  - reason: x": "rule",
		"ignore:\n  - rule: x\n    reason: y\n    till: 1":         "till",
		"ignore:\n  - rule: x\n    reason: y\n    until: 1.1.2027": "2027-03-31",
		"targets:\n\t- a": "tabs",
		"targets:\n  a":   "list item",
		"just text":       "key: value",
		"  indented: x":   "indentation",
	} {
		if _, err := parseConfig([]byte(bad)); err == nil || !strings.Contains(err.Error(), says) || !strings.Contains(err.Error(), "line ") {
			t.Errorf("%q: %v, want %q", bad, err, says)
		}
	}
}

func FuzzParseConfig(f *testing.F) {
	f.Add([]byte("targets:\n  - a\nignore:\n  - rule: x\n    reason: y\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if cfg, err := parseConfig(b); err == nil && len(cfg.lists["targets"]) > len(cfg.targetLines) {
			t.Errorf("%d targets, %d lines", len(cfg.lists["targets"]), len(cfg.targetLines))
		}
	})
}
