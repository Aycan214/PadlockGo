package rules

import (
	"slices"
	"strings"
	"time"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
)

const oneDay = 24 * time.Hour

// thresholds are how little time may be left before PadlockGo speaks up. They
// follow the lifetime: a 6-day certificate with 2 days left is normal, a
// 200-day one is not. Clients renew with a third of the lifetime left, so a
// healthy setup never reaches them.
func thresholds(life time.Duration) (warn, urgent time.Duration) {
	return min(life/4, 21*oneDay), min(life/10, 7*oneDay)
}

func (e *eval) renewal(c *Chain, sub string) {
	leaf := c.Leaf()
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	left := leaf.NotAfter.Sub(e.Now)
	warn, urgent := thresholds(life)
	soon := left < warn && left > 0
	switch {
	case soon && e.newer(c) != nil:
		n := e.newer(c)
		f := e.add("renewal.not-deployed", sub, i18n.Tf("The server's certificate expires on %s (%d day(s) left). The logs show one issued on %s that is valid until %s.",
			day(leaf.NotAfter), days(e.Now, leaf.NotAfter), day(n.NotBefore), day(n.NotAfter)))
		f.Confidence = scanner.ConfidenceLikely
		f.BreaksOn, f.Clients = leaf.NotAfter, everyone()
	case soon:
		f := e.add("renewal.expires-soon", sub, i18n.Tf("It expires on %s: %d of its %d days are left.", day(leaf.NotAfter), days(e.Now, leaf.NotAfter), int((life+time.Second).Hours()/24)))
		if left < urgent {
			f.Severity = high
		}
		f.BreaksOn, f.Clients = leaf.NotAfter, everyone()
	}

	if w := c.Window; w.State == facts.Yes && e.Now.After(w.End) {
		window := i18n.Tf("The CA wanted it renewed between %s and %s.", day(w.Start), day(w.End))
		if w.ExplanationURL != "" {
			window += " " + i18n.Tf("The CA explains: %s", w.ExplanationURL)
		}
		if w.End.Before(leaf.NotBefore.Add(life / 2)) {
			e.add("renewal.ca-asks-replacement", sub, window)
		} else if !soon {
			e.add("renewal.overdue", sub, window)
		}
	}
	e.caaBlocks(c, sub)

	if first := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC); c.Full.Known() && life > 100*oneDay && e.Now.Before(first) && leaf.NotAfter.After(first) {
		e.add("renewal.lifetime-shrinks", sub, i18n.Tf("This one lasts %d days and runs until %s; its successor may last at most 100 days if it is issued after 15 March 2027.", int((life+time.Second).Hours()/24), day(leaf.NotAfter)))
	}
}

// newer is a certificate from the logs that should have replaced this one.
func (e *eval) newer(c *Chain) *facts.Issued {
	leaf, n := c.Leaf(), e.h.Newer
	if n == nil || n.NotBefore.Before(leaf.NotBefore.Add(oneDay)) || !n.NotAfter.After(leaf.NotAfter) {
		return nil
	}
	if e.Now.Sub(n.NotBefore) < oneDay {
		return nil // it may still be on its way
	}
	return n
}

// caaBlocks compares the CAA record with the CA that issued the certificate.
func (e *eval) caaBlocks(c *Chain, sub string) {
	d := e.h.DNS
	if d == nil || d.CAAState != facts.Yes || len(d.CAA) == 0 || len(c.CAANames) == 0 {
		return
	}
	tag := "issue"
	leaf := c.Leaf()
	// Only a wildcard certificate is bound by issuewild.
	exact := slices.ContainsFunc(leaf.DNSNames, func(n string) bool { return strings.EqualFold(n, e.h.Target.Host) })
	wild := slices.ContainsFunc(leaf.DNSNames, func(n string) bool { return strings.HasPrefix(n, "*.") })
	if !exact && wild && slices.ContainsFunc(d.CAA, func(r facts.CAA) bool { return r.Tag == "issuewild" }) {
		tag = "issuewild"
	}
	var allowed []string
	some := false
	for _, r := range d.CAA {
		if r.Tag != tag {
			continue
		}
		some = true
		name, _, _ := strings.Cut(r.Value, ";")
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			allowed = append(allowed, name)
		}
	}
	if !some || slices.ContainsFunc(allowed, func(a string) bool { return slices.Contains(c.CAANames, a) }) {
		return
	}
	text := i18n.Tf("The CAA record at %s allows only %s; this certificate comes from %s, which answers to %s.", d.CAADomain, strings.Join(allowed, ", "), issuerName(leaf), some5(c.CAANames))
	if len(allowed) == 0 {
		text = i18n.Tf("The CAA record at %s allows no CA at all; this certificate comes from %s.", d.CAADomain, issuerName(leaf))
	}
	f := e.add("renewal.caa-blocks", sub, text)
	f.Confidence = scanner.ConfidenceLikely
	f.BreaksOn, f.Clients = leaf.NotAfter, everyone()
}

func some5(s []string) string { return some(s, 5) }
