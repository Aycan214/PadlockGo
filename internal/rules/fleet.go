package rules

import (
	"crypto/sha256"
	"crypto/x509"
	"slices"
	"strings"
	"time"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
)

// addresses compares the servers behind one name.
func (e *eval) addresses() {
	if len(e.h.Servers) < 2 {
		return
	}
	// usable says whether a certificate works today; expiry and name are what
	// goes wrong when one server is missed.
	usable := func(c *x509.Certificate) bool {
		return c != nil && e.Now.Before(c.NotAfter) && !e.Now.Before(c.NotBefore) && c.VerifyHostname(e.h.Target.Host) == nil
	}
	why := func(c *x509.Certificate) string {
		switch {
		case !e.Now.Before(c.NotAfter):
			return i18n.Tf("expired on %s", day(c.NotAfter))
		case e.Now.Before(c.NotBefore):
			return i18n.Tf("valid only from %s", day(c.NotBefore))
		}
		return i18n.Tf("for another name: %s", some(c.DNSNames, 2))
	}
	var best *x509.Certificate
	for _, s := range e.h.Servers {
		if l := s.Chain.Leaf(); usable(l) && (best == nil || l.NotAfter.After(best.NotAfter)) {
			best = l
		}
	}
	for _, s := range e.h.Servers {
		addr := s.Addr.String()
		if s.Err != "" && s.Addr.IsLoopback() {
			continue // "localhost" is ::1 as well, and few test servers listen there
		}
		if s.Err != "" {
			f := e.add("fleet.address-down", addr, i18n.Tf("%s: %s.", addr, i18n.T(s.Err)))
			f.Confidence = scanner.ConfidenceLikely
			continue
		}
		l := s.Chain.Leaf()
		if l == nil || best == nil || l.Equal(best) {
			continue
		}
		if !usable(l) {
			if l.Equal(e.h.Leaf()) {
				continue // reported as this host's own certificate problem
			}
			f := e.add("fleet.inconsistent", addr, i18n.Tf("%s sends a certificate that does not work (%s), other addresses send a good one.", addr, why(l)))
			f.Severity = high
			continue
		}
		// A CDN may well use several healthy certificates. Only one that is
		// about to run out while another was renewed means a missed server.
		warn, _ := thresholds(l.NotAfter.Sub(l.NotBefore))
		if l.NotAfter.Sub(e.Now) < warn && best.NotAfter.Sub(e.Now) > 2*warn && kind(l) == kind(best) {
			f := e.add("fleet.inconsistent", addr, i18n.Tf("%s still sends the certificate that expires on %s; another address already has one valid until %s.", addr, day(l.NotAfter), day(best.NotAfter)))
			f.BreaksOn, f.Clients = l.NotAfter, []string{i18n.T("some visitors")}
		}
	}
}

// fleet compares all endpoints with each other.
func (in *Input) fleet() []scanner.Finding {
	type use struct {
		h    *Host
		cert *x509.Certificate
	}
	keys := map[[32]byte][]use{}
	var order [][32]byte
	for _, h := range in.Hosts {
		for _, c := range h.Chains {
			l := c.Leaf()
			if l == nil {
				continue
			}
			k := sha256.Sum256(l.RawSubjectPublicKeyInfo)
			if slices.ContainsFunc(keys[k], func(u use) bool { return u.cert.Equal(l) }) {
				continue
			}
			if len(keys[k]) == 0 {
				order = append(order, k)
			}
			keys[k] = append(keys[k], use{h, l})
		}
	}
	var out []scanner.Finding
	for _, k := range order {
		uses := keys[k]
		if len(uses) < 2 {
			continue
		}
		var names []string
		for _, u := range uses {
			names = append(names, u.h.name()+" ("+i18n.Tf("until %s", day(u.cert.NotAfter))+")")
		}
		out = append(out, finding(uses[0].h, "fleet.shared-key", "", i18n.Tf("%d different certificates use the same key: %s.", len(uses), some(names, 4))))
	}
	return out
}

// Newest finds the newest certificate in issued that covers host.
func Newest(issued []facts.Issued, host string) *facts.Issued {
	var best *facts.Issued
	for i, c := range issued {
		if best != nil && !c.NotBefore.After(best.NotBefore) {
			continue
		}
		if slices.ContainsFunc(c.Names, func(n string) bool { return covers(strings.ToLower(n), host) }) {
			best = &issued[i]
		}
	}
	return best
}

func covers(name, host string) bool {
	if base, ok := strings.CutPrefix(name, "*."); ok {
		_, rest, _ := strings.Cut(host, ".")
		return rest == base
	}
	return name == host
}

// LeastLeft is the shortest remaining validity, for the summary.
func LeastLeft(c *x509.Certificate, now time.Time) int { return days(now, c.NotAfter) }
