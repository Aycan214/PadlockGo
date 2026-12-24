package rules

import (
	"crypto/x509"
	"slices"
	"strings"
	"time"

	"github.com/Aycan214/padlockgo/internal/ct"
	"github.com/Aycan214/padlockgo/internal/data"
	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/trust"
)

// Chain is a certificate chain with everything that was found out about it.
type Chain struct {
	facts.Chain
	// Fetched are intermediates the server left out, found through the
	// address in the certificate.
	Fetched []*x509.Certificate
	// Sent is the answer of the stores for what the server sends, Full with
	// the fetched certificates added.
	Sent, Full trust.Result
	// Missing is the certificate whose issuer was not sent, nil if complete.
	Missing *x509.Certificate
	// Broken is the CA at which a path to a known root breaks, and Fault why.
	Broken *x509.Certificate
	Fault  trust.Fault
	// Issuer is the CA certificate above the server's, nil if not found.
	Issuer *x509.Certificate
	// KnownCA: the missing issuer is a CA that browsers know.
	KnownCA bool

	SCTs       []ct.SCT
	ChromeCT   ct.Problem
	AppleCT    ct.Problem
	Revocation facts.Revocation
	Window     facts.Window
	// CAANames are the names the issuing CA accepts in CAA records, nil if
	// PadlockGo does not know the CA.
	CAANames []string
}

// Host is one endpoint with its chains.
type Host struct {
	*facts.Endpoint
	Chains []Chain
	// Others are the further addresses of the name, as far as they answer.
	// Each is a server of its own with its chains, a few answers about its
	// settings, and its first page.
	Others []*Host
	// Newer is the newest certificate for this name in the public logs.
	Newer *facts.Issued
	// WildcardDNS: any name below the domain resolves, so a name that
	// resolves proves nothing.
	WildcardDNS bool
	// File is set for a certificate file instead of a server.
	File string
	// KeyMismatch: the private key given with a file belongs to another one.
	KeyMismatch bool
}

// Unanswered: port 80 sends visitors to https:// on this very host, and there
// no answer came in time. That is an outage or a firewall that limits
// connections, not a site without HTTPS.
func (h *Host) Unanswered() bool {
	if h.TLS != nil || h.Web == nil || len(h.Web.Plain) == 0 || !slices.ContainsFunc(h.Servers, func(s facts.Server) bool { return s.Silent }) {
		return false
	}
	scheme, host := hopHost(h.Web.Plain[0].Location)
	return scheme == "https" && host == h.Target.Host
}

// Input is everything the rules look at.
type Input struct {
	Now    time.Time // the date of --at, else the start of the run
	Data   *data.Bundle
	Events []data.Event
	Hosts  []*Host
	// Policy is the TLSRef guideline to compare with, or "".
	Policy string
	// Today is the real date: the CT list is as old as it is, whatever --at
	// says.
	Today time.Time
}

// eval is the evaluation of one host.
type eval struct {
	*Input
	h   *Host
	out []scanner.Finding
}

// Run applies every rule.
func Run(in *Input) []scanner.Finding {
	var out []scanner.Finding
	for _, h := range in.Hosts {
		e := &eval{Input: in, h: h}
		e.host()
		out = append(out, e.out...)
	}
	out = append(out, in.fleet()...)
	for i := range out {
		// Two rules may have the same finding for two chains of one server.
		for j := range i {
			if out[j].Fingerprint == out[i].Fingerprint && out[j].Severity < out[i].Severity {
				out[j], out[i] = out[i], out[j]
			}
		}
	}
	seen := map[string]bool{}
	out = slices.DeleteFunc(out, func(f scanner.Finding) bool {
		dup := seen[f.Fingerprint]
		seen[f.Fingerprint] = true
		return dup
	})
	for i := range out {
		out[i].Subject = shown(out[i].Subject)
	}
	return out
}

// url identifies the host in findings.
func (h *Host) url() string {
	if h.File != "" {
		return h.File
	}
	return h.Target.URL()
}

func (h *Host) name() string {
	if h.File != "" {
		return h.File
	}
	return h.Target.Host
}

// add reports a finding and returns it for changes.
func (e *eval) add(id, subject, evidence string) *scanner.Finding {
	f := finding(e.h, id, subject, evidence)
	e.out = append(e.out, f)
	return &e.out[len(e.out)-1]
}

func finding(h *Host, id, subject, evidence string) scanner.Finding {
	rule, ok := Lookup(id)
	if !ok {
		panic("unknown rule " + id)
	}
	f := scanner.NewFinding(rule, h.url(), h.name(), subject, evidence)
	f.File, f.Line = h.Target.File, h.Target.Line
	return f
}

func (e *eval) has(id string) bool {
	return slices.ContainsFunc(e.out, func(f scanner.Finding) bool { return f.RuleID == id })
}

// AllChains are the chains of every address of the name.
func (h *Host) AllChains() []Chain {
	out := slices.Clone(h.Chains)
	for _, o := range h.Others {
		out = append(out, o.Chains...)
	}
	return out
}

// server runs the rules for what one address shows.
func (e *eval) server() {
	for i := range e.h.Chains {
		e.chain(i)
	}
	if e.h.TLS != nil && e.h.File == "" {
		e.protocol()
		e.cipher()
		e.policy()
	}
	if e.h.File == "" && e.h.Target.HTTP() {
		e.web()
	}
}

// host runs all rules for one endpoint.
func (e *eval) host() {
	e.server()
	e.elsewhere()
	if e.h.PlainOnly() {
		f := e.add("protocol.no-starttls", "", i18n.Tf("%s: %s.", e.h.Target.URL(), i18n.T(e.h.Reason)))
		if e.h.Target.Scheme == "smtp" {
			f.Evidence += " " + i18n.T("Mail to this server crosses the internet in plain text.")
		}
	}
	if e.h.DNS != nil {
		e.dns()
	}
	if e.h.Status == facts.StatusOK && e.h.File == "" {
		e.addresses()
	}
	if e.h.Target.Scheme == "smtp" && e.h.Target.Port == 25 {
		e.mail()
	}
}

// mail softens what matters less between mail servers: they encrypt when they
// can and deliver anyway when they can't, so a stricter setup may even mean
// less encryption.
func (e *eval) mail() {
	for i := range e.out {
		f := &e.out[i]
		if f.RuleID == "protocol.no-starttls" {
			continue // this is the plain text that the others are compared with
		}
		switch f.Category {
		case scanner.CategoryCert, scanner.CategoryTrust, scanner.CategoryRenewal:
			if f.Severity > medium {
				f.Severity = medium
				f.Evidence += " " + i18n.T("Mail servers usually deliver anyway; those that check certificates (MTA-STS) do not.")
			}
		case scanner.CategoryProtocol, scanner.CategoryCipher:
			if f.Severity > low {
				f.Severity = low
				f.Evidence += " " + i18n.T("Between mail servers the alternative is often no encryption at all, so this counts less here.")
			}
		}
	}
}

func day(t time.Time) string { return i18n.Date(t) }

// days counts whole days between two moments.
func days(from, to time.Time) int { return int(to.Sub(from).Hours() / 24) }

// some lists at most n items and counts the rest.
func some(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:n], ", ") + i18n.Tf(" and %d more", len(items)-n)
}

func cn(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	if len(c.Subject.Organization) > 0 {
		return c.Subject.Organization[0]
	}
	if len(c.DNSNames) > 0 {
		return c.DNSNames[0]
	}
	return "?"
}

func issuerName(c *x509.Certificate) string {
	name := c.Issuer.CommonName
	if len(c.Issuer.Organization) > 0 && !strings.Contains(name, c.Issuer.Organization[0]) {
		if name != "" {
			return name + " (" + c.Issuer.Organization[0] + ")"
		}
		return c.Issuer.Organization[0]
	}
	if name == "" {
		return "?"
	}
	return name
}

// PlainOnly: the service answers in its own protocol, but has no TLS.
func (h *Host) PlainOnly() bool {
	return h.Status == facts.StatusNoTLS && slices.ContainsFunc(h.Servers, func(s facts.Server) bool { return s.PlainOnly })
}
