package rules

import (
	"slices"

	"golang.org/x/net/publicsuffix"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
)

// knownTags are the CAA properties of the IANA registry.
var knownTags = []string{"issue", "issuewild", "iodef", "issuemail", "issuevmc", "contactemail", "contactphone"}

func (e *eval) dns() {
	d := e.h.DNS
	if d.DanglingCNAME != "" {
		f := e.add("dns.dangling-cname", "", i18n.Tf("%s is an alias for %s, which does not exist.", e.h.Target.Host, d.DanglingCNAME))
		f.Confidence = scanner.ConfidenceLikely
	}
	if d.CAAError != "" {
		e.add("dns.caa-invalid", "", i18n.Tf("At %s: %s.", d.CAADomain, i18n.T(d.CAAError)))
		return
	}
	if d.CAAState != facts.Yes {
		return
	}
	for _, r := range d.CAA {
		if r.Critical && !slices.Contains(knownTags, r.Tag) {
			e.add("dns.caa-invalid", "", i18n.Tf("At %s: the critical property %q is not known.", d.CAADomain, r.Tag))
			return
		}
	}
	// Once per registered domain: one record there covers everything below.
	if len(d.CAA) > 0 || len(e.h.Chains) == 0 || !e.h.Chains[0].Full.Known() {
		return
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(e.h.Target.Host)
	if err != nil {
		return
	}
	for _, h := range e.Hosts {
		if h == e.h {
			break
		}
		if o, err := publicsuffix.EffectiveTLDPlusOne(h.Target.Host); err == nil && o == domain && h.DNS != nil && h.DNS.CAAState == facts.Yes && len(h.DNS.CAA) == 0 && len(h.Chains) > 0 && h.Chains[0].Full.Known() {
			return
		}
	}
	e.add("dns.no-caa", domain, i18n.Tf("Neither %s nor a parent domain has one.", e.h.Target.Host))
}
