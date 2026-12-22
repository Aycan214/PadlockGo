package analyze

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/Aycan214/padlockgo/internal/clients"
	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/probe"
	"github.com/Aycan214/padlockgo/internal/rules"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/tlswire"
	"github.com/Aycan214/padlockgo/internal/trust"
)

// coverage writes down what was seen and what was not.
func (r *run) coverage() {
	c := &r.rep.Coverage
	again := i18n.T("Run PadlockGo again. If it stays this way, a firewall probably limits connections from here; allow this machine or raise --timeout.")
	// advice is what to do about reason: usual, unless the time was up.
	advice := func(reason, usual string) string {
		if probe.TooSlow(i18n.T(reason)) {
			return i18n.Tf("Give the server more time with --host-timeout (now %d s), or run PadlockGo closer to it.", int(r.Prober.Budget.Seconds()))
		}
		return usual
	}
	for _, h := range r.hosts {
		t := h.Target
		c.Connections += h.Connections
		gap := func(what, status, reason, fix string, counts bool) {
			r.gap(scanner.NotChecked{Host: name(h), URL: address(h), What: what, Status: status, Reason: reason, Fix: fix, Counts: counts})
		}
		if h.Status == facts.StatusNoDNS && t.Origin != facts.Given {
			// A name from old certificates. It only matters if it still
			// points somewhere.
			if h.DNS == nil || h.DNS.DanglingCNAME == "" {
				if t.Origin != facts.FromGuess {
					c.Retired = append(c.Retired, t.Host)
				}
				continue
			}
		}
		c.Hosts++
		r.rep.Endpoints = append(r.rep.Endpoints, r.endpoint(h))
		counts := t.Origin == facts.Given || r.StrictHosts
		if h.Status != facts.StatusOK {
			if h.DNS != nil && h.DNS.DanglingCNAME != "" || r.plainOnly(h) || h.PlainOnly() && r.selected("protocol.no-starttls") {
				c.Checked++ // the answer is a finding
				continue
			}
			gap("", string(h.Status), i18n.T(h.Reason), advice(h.Reason, fixFor(h.Status, t)), counts)
			continue
		}
		c.Checked++
		for _, g := range h.Gaps {
			fix := advice(g.Reason, again)
			if g.Minor {
				fix = i18n.T("Nothing to do: the certificate, the versions and the weak ciphers were checked. The server lists the rest itself: SHOW VARIABLES LIKE '%cipher%'.")
			}
			gap(g.What, "unknown", i18n.T(g.Reason), fix, !g.Minor)
		}
		for _, o := range h.Others {
			at := o.Servers[0].Addr.String()
			for _, g := range o.Gaps {
				fix := advice(g.Reason, again)
				if g.Minor {
					fix = i18n.T("Nothing to do if this server has the same configuration as the first one; its certificate was checked.")
				}
				gap(at+": "+g.What, "unknown", i18n.T(g.Reason), fix, !g.Minor)
			}
			if w := o.Web; w != nil && len(w.Secure) > 0 && w.Secure[0].Err != "" && !w.Secure[0].NotHTTP && !o.TLS.ClientCertRequired && r.category(scanner.CategoryHTTPS) {
				gap(at+": "+i18n.T("website"), "unknown", i18n.T(w.Secure[0].Err), advice(w.Secure[0].Err, again), true)
			}
		}
		for i, ch := range h.AllChains() {
			if slices.ContainsFunc(h.AllChains()[:i], func(c rules.Chain) bool { return c.Leaf() != nil && c.Leaf().Equal(ch.Leaf()) }) {
				continue // several addresses, one certificate
			}
			if ch.Leaf() == nil {
				gap(i18n.T("certificate"), "unknown", i18n.Tf("the certificate could not be read: %s", ch.Bad), i18n.T("Check it with openssl s_client -connect and have it reissued if it is damaged."), true)
				continue
			}
			if ch.Revocation.State == facts.Unknown {
				gap(i18n.T("revocation"), "unknown", i18n.Tf("%s: %s", ch.Revocation.URL, i18n.T(ch.Revocation.Note)), i18n.T("Allow this machine to download the CA's revocation list, or skip the rule with --skip trust.revoked."), true)
			}
			if ch.Window.State == facts.Unknown {
				gap(i18n.T("renewal window"), "unknown", i18n.Tf("the CA's service did not answer: %s", i18n.T(ch.Window.Note)), i18n.T("Nothing to do: the expiry date was checked anyway."), false)
			}
		}
		if h.TLS.ClientCertRequired {
			gap(i18n.T("website"), "unknown", i18n.T("the server wants a client certificate"), i18n.T("Nothing to do: the certificate and the TLS settings were checked. Redirects and HSTS are only visible with a client certificate."), false)
			continue
		}
		if w := h.Web; w != nil && r.category(scanner.CategoryHTTPS) {
			if len(w.Secure) > 0 && w.Secure[0].Err != "" {
				reason, fix := i18n.T(w.Secure[0].Err), i18n.T("If this is not a website, name its protocol, for example tls://host:port.")
				switch {
				case w.Secure[0].NoConn:
					fix = advice(w.Secure[0].Err, again)
				case w.Secure[0].OldTLS:
					reason = i18n.Tf("a current TLS client can't open the page (%s)", reason)
					fix = i18n.T("Fix the findings on the certificate, protocols and ciphers first; then redirects and HSTS can be checked too.")
				}
				// Another protocol on this port is not a missing answer.
				gap(i18n.T("website"), "unknown", reason, fix, !w.Secure[0].NotHTTP)
			}
			if w.PlainState == facts.Unknown {
				gap(i18n.T("redirect from HTTP"), "unknown", i18n.T(w.Note), advice(w.Note, again), true)
			}
		}
	}
	slices.Sort(c.Retired)
}

// plainOnly: the site works without TLS, which the rules report.
func (r *run) plainOnly(h *rules.Host) bool {
	return h.Target.Port == 443 && !h.Unanswered() && h.Web != nil && h.Web.PlainState == facts.Yes && h.Web.Plain[0].Status > 0 && h.Web.Plain[0].Status < 400 && r.selected("https.missing")
}

func name(h *rules.Host) string {
	if h.File != "" {
		return h.File
	}
	return h.Target.Host
}

func address(h *rules.Host) string {
	if h.File != "" {
		return h.File
	}
	return h.Target.URL()
}

func fixFor(s facts.Status, t facts.Target) string {
	switch s {
	case facts.StatusNoDNS:
		return i18n.T("Check the spelling, or remove the host from the list if it is gone.")
	case facts.StatusNoTLS:
		if t.HTTP() {
			return i18n.T("If the port speaks another protocol, name it, for example smtp://host:25. Otherwise switch TLS on for it.")
		}
		return i18n.T("Switch TLS on for this service, or check the port and the protocol.")
	case facts.StatusFailed:
		if t.Scheme == "mysql" {
			return i18n.T("Run PadlockGo on a machine that may log in there. If the address is blocked, FLUSH HOSTS on the server frees it.")
		}
		return i18n.T("Check the network connection of this machine and run PadlockGo again.")
	}
	return i18n.T("Check that the server runs and that its firewall lets this machine in. If it is meant to be internal, run PadlockGo inside that network.")
}

func (r *run) endpoint(h *rules.Host) scanner.Endpoint {
	e := scanner.Endpoint{URL: address(h), Host: name(h), Port: h.Target.Port, Origin: string(h.Target.Origin), Status: string(h.Status), Connections: h.Connections}
	for _, a := range h.Addresses {
		e.Addresses = append(e.Addresses, a.String())
	}
	if t := h.TLS; t != nil && h.File == "" {
		e.Protocols = map[string]string{}
		for _, v := range []uint16{tlswire.SSL20, tlswire.SSL30, tlswire.TLS10, tlswire.TLS11, tlswire.TLS12, tlswire.TLS13} {
			if t.Partial && t.Versions[v] == facts.NotAsked {
				continue
			}
			e.Protocols[tlswire.VersionName(v)] = fmtState(t.Versions[v])
		}
		for _, v := range []uint16{tlswire.TLS13, tlswire.TLS12, tlswire.TLS11, tlswire.TLS10, tlswire.SSL30} {
			for _, id := range t.Suites[v] {
				if n := tlswire.Lookup(id).Name; !slices.Contains(e.Ciphers, n) {
					e.Ciphers = append(e.Ciphers, n)
				}
			}
		}
		e.Partial = t.Partial
		for _, g := range t.Groups {
			e.Groups = append(e.Groups, tlswire.LookupGroup(g).Name)
		}
		for _, c := range clients.Check(t, h.Target.HTTP(), !t.Partial && len(h.Gaps) == 0) {
			row := scanner.Client{Name: c.Name, Year: c.Year, Connects: fmtState(c.State), Reason: c.Reason}
			if c.State == facts.Yes {
				row.Version = tlswire.VersionName(c.Version)
			}
			e.Clients = append(e.Clients, row)
		}
	}
	if w := h.Web; w != nil && len(w.Secure) > 0 && len(w.Secure[0].HSTS) > 0 {
		e.HSTS = scanner.SanitizeEvidence(w.Secure[0].HSTS[0])
	}
	if len(h.Chains) == 0 || h.Chains[0].Leaf() == nil {
		return e
	}
	c := h.Chains[0]
	leaf := c.Leaf()
	sum := sha256.Sum256(leaf.Raw)
	e.Certificate = &scanner.CertInfo{
		Subject: scanner.SanitizeEvidence(leaf.Subject.String()), Issuer: scanner.SanitizeEvidence(leaf.Issuer.String()),
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(), DaysLeft: rules.LeastLeft(leaf, r.now), Key: rules.KeyName(leaf), SHA256: hex.EncodeToString(sum[:]),
	}
	for i, n := range leaf.DNSNames {
		if i == 100 {
			e.Certificate.Names = append(e.Certificate.Names, fmt.Sprintf("... (%d)", len(leaf.DNSNames)))
			break
		}
		e.Certificate.Names = append(e.Certificate.Names, scanner.SanitizeEvidence(n))
	}
	path := c.Full.Best()
	if len(path) == 0 {
		path = c.Certs
	}
	for _, cert := range path {
		e.Chain = append(e.Chain, scanner.SanitizeEvidence(cert.Subject.String()))
	}
	e.Trust = map[string]scanner.StoreTrust{}
	for _, v := range c.Full.Verdicts {
		st := scanner.StoreTrust{Trusted: v.Trusted}
		if c.Full.Private {
			st = scanner.StoreTrust{Reason: i18n.T("your own CA")}
		} else if v.Trusted && len(v.Hits) > 0 && v.Hits[0].Event.Date.Before(leaf.NotAfter) {
			st.Until = v.Hits[0].Event.Date
			st.Reason = i18n.T("a CA in the chain has a P-256 key")
		} else if !v.Trusted {
			switch v.Why {
			case trust.IssuedTooLate:
				st.Reason = i18n.Tf("only accepts certificates issued by %s", i18n.Date(v.IssuedUntil))
			case trust.NameLimited:
				st.Reason = i18n.T("only accepts the root for certain domains")
			case trust.PastEvent:
				st.Reason = i18n.T("a CA in the chain has a P-256 key")
			default:
				st.Reason = i18n.T("no path to a trusted root")
			}
		}
		e.Trust[string(v.Store)] = st
	}
	return e
}

// checks sums up the categories. One that had nothing to look at is passed,
// with the reason.
func (r *run) checks() {
	servers, opened, failed, files, many := 0, 0, 0, 0, false
	leaves := map[string]bool{}
	for _, h := range r.hosts {
		if h.File != "" {
			files++
		}
		if h.TLS != nil && h.File == "" {
			servers++
			many = many || len(h.Servers) > 1
		}
		if h.Target.HTTP() && (h.TLS != nil || r.plainOnly(h)) {
			switch w := h.Web; {
			case h.TLS == nil || w != nil && len(w.Secure) > 0 && w.Secure[0].Err == "":
				opened++ // without TLS the open page is the answer
			case w != nil && len(w.Secure) > 0 && !w.Secure[0].NotHTTP:
				failed++
			}
		}
		for _, c := range h.AllChains() {
			if c.Leaf() != nil {
				leaves[string(c.Leaf().Raw)] = true
			}
		}
	}
	for _, cat := range scanner.AllCategories {
		if !r.category(cat) {
			continue
		}
		c := scanner.CheckResult{ID: string(cat), Name: cat.Label(), Category: cat, Status: scanner.StatusOK}
		na := func(why string) { c.Status, c.Note = scanner.StatusNotApplicable, why }
		switch cat {
		case scanner.CategoryCert, scanner.CategoryTrust, scanner.CategoryRenewal:
			if len(leaves) == 0 {
				na(i18n.T("no certificate was seen"))
			}
		case scanner.CategoryProtocol, scanner.CategoryCipher:
			if servers == 0 {
				na(i18n.T("no TLS server was checked"))
			}
			if servers == 0 && files > 0 {
				na(i18n.T("a certificate file has no server settings"))
			}
		case scanner.CategoryHTTPS:
			switch {
			case opened > 0:
			case failed > 0: // a 100 would be made up
				c.Status, c.Note = scanner.StatusSkipped, i18n.T("no website could be opened")
			default:
				na(i18n.T("no website was checked"))
			}
		case scanner.CategoryDNS:
			switch {
			case r.Offline:
				na(i18n.T("switched off by --offline"))
			case !slices.ContainsFunc(r.hosts, func(h *rules.Host) bool { return h.DNS != nil }):
				na(i18n.T("no public host name was checked"))
			}
		case scanner.CategoryFleet:
			if !many && len(leaves) < 2 {
				na(i18n.T("there is only one address and one certificate, so nothing to compare"))
			}
		}
		if len(r.hosts) == 0 || r.rep.Coverage.Checked == 0 {
			c.Status, c.Note = scanner.StatusSkipped, i18n.T("no server could be checked")
		}
		r.rep.Checks = append(r.rep.Checks, c)
	}
}
