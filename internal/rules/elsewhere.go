package rules

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
)

// place is a finding with the addresses it is true of.
type place struct {
	scanner.Finding
	at []netip.Addr
}

// elsewhere applies the rules for one server to the further addresses of the
// name as well, because visitors get any of them. What is true everywhere is
// one finding; the rest names its addresses.
func (e *eval) elsewhere() {
	i := slices.IndexFunc(e.h.Servers, func(s facts.Server) bool { return s.Err == "" })
	if len(e.h.Others) == 0 || i < 0 {
		return
	}
	own := e.h.Servers[i].Addr
	all := []netip.Addr{own}
	var places []place
	for _, f := range e.out {
		places = append(places, place{f, []netip.Addr{own}})
	}
	for _, h := range e.h.Others {
		addr := h.Servers[0].Addr
		all = append(all, addr)
		o := &eval{Input: e.Input, h: h}
		h.DNS, h.Newer, h.WildcardDNS = e.h.DNS, e.h.Newer, e.h.WildcardDNS
		o.server()
		for _, f := range o.out {
			i := slices.IndexFunc(places, func(p place) bool { return same(p.Finding, f) })
			if i < 0 {
				i, places = len(places), append(places, place{Finding: f})
			}
			if !slices.Contains(places[i].at, addr) {
				places[i].at = append(places[i].at, addr)
			}
		}
	}

	// An address is fine if a visitor gets there without an error.
	fine := slices.DeleteFunc(slices.Clone(all), func(a netip.Addr) bool {
		return slices.ContainsFunc(places, func(p place) bool {
			return p.Severity >= high && aboutChain(p.Finding) && slices.Contains(p.at, a)
		})
	})
	e.out = nil
	for _, p := range places {
		if len(p.at) < len(all) && (p.at[0] != own || e.compared(p.Finding)) {
			e.name(&p, own, fine)
		}
		e.out = append(e.out, p.Finding)
	}
}

// same reports whether two addresses have one finding in common. Settings
// come from one configuration, whatever the details, and a remark is not worth
// repeating. But two bad certificates are two things to repair.
func same(a, b scanner.Finding) bool {
	if a.RuleID != b.RuleID || b.Severity > a.Severity {
		return false
	}
	// The subject is empty where only one certificate was seen.
	one := a.Subject == b.Subject || a.Subject == "" || b.Subject == ""
	return a.Evidence == b.Evidence && one || !aboutChain(a) && a.Category != scanner.CategoryRenewal || a.Severity <= low
}

func aboutChain(f scanner.Finding) bool {
	return f.Category == scanner.CategoryCert || f.Category == scanner.CategoryTrust
}

// compared reports whether the further addresses would have shown the finding
// as well, so that it can be said that they don't have it.
func (e *eval) compared(f scanner.Finding) bool {
	id := f.RuleID
	for _, h := range e.h.Others {
		switch f.Category {
		case scanner.CategoryCert, scanner.CategoryTrust, scanner.CategoryRenewal:
			// Any program gets the first certificate; the next one shows up
			// only if the few questions happened to need it.
			if f.Subject != "" && f.Subject != e.subject(0) && len(h.Chains) < 2 {
				return false
			}
		case scanner.CategoryProtocol, scanner.CategoryCipher:
			// Only these were asked about.
			asked := []string{"protocol.legacy-only", "protocol.legacy-tls", "protocol.sslv3", "protocol.no-tls13", "cipher.broken", "cipher.3des", "cipher.static-rsa", "cipher.weak-dh", "cipher.unsafe-dh", "cipher.dhe"}
			if len(h.Gaps) > 0 || !slices.Contains(asked, id) {
				return false
			}
		case scanner.CategoryHTTPS:
			if !strings.HasPrefix(id, "https.hsts-") || h.Web == nil || len(h.Web.Secure) == 0 || h.Web.Secure[0].Err != "" {
				return false
			}
		}
	}
	return true
}

// name writes the addresses into the finding. own is the first address, fine
// are the ones that work.
func (e *eval) name(p *place, own netip.Addr, fine []netip.Addr) {
	var addrs []string
	for _, a := range p.at {
		addrs = append(addrs, a.String())
	}
	where := some(addrs, 3)
	if p.at[0] != own { // which keeps the identity it has without the others
		p.Fingerprint = finding(e.h, p.RuleID, strings.TrimSpace(addrs[0]+" "+p.Subject), "").Fingerprint
	}
	if p.Subject == "" {
		p.Subject = where
	} else {
		p.Subject = where + ", " + p.Subject
	}
	p.Evidence = where + ": " + p.Evidence
	// Only some visitors have trouble if everybody can reach a good server.
	// One with IPv6 alone is out of reach for many.
	v6 := !slices.ContainsFunc(p.at, func(a netip.Addr) bool { return !a.Is6() })
	if !aboutChain(p.Finding) || p.Severity < high || !slices.ContainsFunc(fine, func(a netip.Addr) bool { return a.Is4() || v6 }) {
		return
	}
	p.Severity = high
	if slices.Equal(p.Clients, everyone()) {
		p.Clients = []string{i18n.T("some visitors")}
	}
	p.Remediation = i18n.T("The other addresses of this name already send a certificate that works. Install the same certificate and intermediates here, reload the server, and let the renewal job update every server.")
}
