package rules

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Aycan214/padlockgo/internal/data"
	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/trust"
)

// KeyName is "ECDSA P-256" or "RSA 2048".
func KeyName(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	case *dsa.PublicKey:
		return "DSA"
	}
	if c.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		return c.PublicKeyAlgorithm.String()
	}
	return "unknown"
}

func kind(c *x509.Certificate) string {
	name, _, _ := strings.Cut(KeyName(c), " ")
	return name
}

// subject tells the certificates of one server apart. A server with one
// certificate needs no subject. It is English whatever the language of the
// report, because it is a part of the finding's identity; shown translates it.
func (e *eval) subject(i int) string {
	if len(e.h.Chains) < 2 || e.h.Chains[i].Leaf() == nil {
		return ""
	}
	k := kind(e.h.Chains[i].Leaf())
	same := 0
	for _, c := range e.h.Chains[:i] {
		if c.Leaf() != nil && kind(c.Leaf()) == k {
			same++
		}
	}
	if same > 0 {
		return fmt.Sprintf("%s certificate %d", k, same+1)
	}
	return k + " certificate"
}

var ofSubject = regexp.MustCompile(`(\S+) certificate(?: (\d+))?$`)

// shown is a subject in the language of the report.
func shown(subject string) string {
	m := ofSubject.FindStringSubmatch(subject)
	if m == nil {
		return subject
	}
	before := strings.TrimSuffix(subject, m[0])
	if m[2] == "" {
		return before + i18n.Tf("%s certificate", m[1])
	}
	n, _ := strconv.Atoi(m[2])
	return before + i18n.Tf("%s certificate %d", m[1], n)
}

// local reports whether this is a developer's own server.
func (h *Host) local() bool {
	name := h.Target.Host
	if ip, err := netip.ParseAddr(name); err == nil {
		return ip.IsLoopback()
	}
	return name == "localhost" || strings.HasSuffix(name, ".localhost") || strings.HasSuffix(name, ".test")
}

// chain judges the certificates of one chain: each cause is reported once,
// not again as its own consequence.
func (e *eval) chain(i int) {
	c := &e.h.Chains[i]
	leaf := c.Leaf()
	if leaf == nil {
		return
	}
	sub := e.subject(i)
	before := len(e.out)

	if e.h.KeyMismatch && i == 0 {
		e.add("cert.key-mismatch", sub, i18n.Tf("The certificate for %s has another public key than the private key file.", cn(leaf)))
	}
	expired := e.Now.After(leaf.NotAfter)
	switch {
	case expired:
		f := e.add("cert.expired", sub, i18n.Tf("It expired on %s, %d day(s) ago.", day(leaf.NotAfter), days(leaf.NotAfter, e.Now)))
		f.BreaksOn, f.Clients = leaf.NotAfter, everyone()
	case e.Now.Before(leaf.NotBefore):
		e.add("cert.not-yet-valid", sub, i18n.Tf("It is valid from %s.", day(leaf.NotBefore)))
	}
	e.names(leaf, sub)

	selfSigned := trust.SelfSigned(leaf) && !c.Full.Private
	if selfSigned {
		f := e.add("cert.self-signed", sub, i18n.Tf("The certificate for %s is signed with its own key.", cn(leaf)))
		if e.h.local() {
			f.Severity = info
			f.Evidence += " " + i18n.T("That is normal for a development server.")
		}
	}
	e.weakKeys(c, sub)
	weak := e.weakSignature(c, sub)

	if len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		e.add("cert.no-server-auth", sub, i18n.Tf("Allowed uses: %s.", some(usages(leaf), 5)))
	}
	if c.Full.Known() {
		e.lifetime(leaf, sub)
	}
	if !selfSigned {
		e.trust(c, sub, weak)
	}
	if c.Revocation.State == facts.Yes {
		text := i18n.Tf("Revoked on %s.", day(c.Revocation.When))
		if c.Revocation.Reason != "" {
			text = i18n.Tf("Revoked on %s, reason: %s.", day(c.Revocation.When), i18n.T(c.Revocation.Reason))
		}
		f := e.add("trust.revoked", sub, text)
		f.BreaksOn, f.Clients = c.Revocation.When, everyone()
	}
	if !expired && !selfSigned {
		e.renewal(c, sub)
	}
	// A discovered host behind a wildcard DNS record may not exist at all.
	if e.h.WildcardDNS && e.h.Target.Origin != facts.Given {
		for k := before; k < len(e.out); k++ {
			if e.out[k].RuleID == "cert.name-mismatch" {
				e.out[k].Confidence = scanner.ConfidenceReview
			}
		}
	}
}

func everyone() []string { return []string{i18n.T("everyone")} }

func (e *eval) names(leaf *x509.Certificate, sub string) {
	if e.h.File != "" && len(leaf.DNSNames)+len(leaf.IPAddresses) > 0 {
		return // a file has no host to compare with
	}
	if len(leaf.DNSNames)+len(leaf.IPAddresses)+len(leaf.URIs) == 0 {
		e.add("cert.no-san", sub, i18n.Tf("Common Name: %s.", cn(leaf)))
		return
	}
	host := e.h.Target.Host
	if leaf.VerifyHostname(host) == nil {
		return
	}
	names := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	f := e.add("cert.name-mismatch", sub, i18n.Tf("The certificate is for %s, not for %s.", some(names, 4), host))
	if e.h.Target.Origin != facts.Given {
		f.Severity, f.Confidence = high, scanner.ConfidenceLikely
	}
	if e.h.local() {
		f.Severity = info
	}
}

func (e *eval) weakKeys(c *Chain, sub string) {
	var bad []string
	for i, cert := range slices.Concat(c.Certs, c.Fetched) {
		if i > 0 && trust.SelfSigned(cert) {
			continue // a root is trusted by being in the store
		}
		short := false
		switch k := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			short = k.N.BitLen() < 2048
		case *ecdsa.PublicKey:
			short = k.Curve.Params().BitSize < 256
		case *dsa.PublicKey:
			short = true
		}
		if short {
			bad = append(bad, fmt.Sprintf("%s (%s)", cn(cert), KeyName(cert)))
		}
	}
	if len(bad) > 0 {
		e.add("cert.weak-key", sub, i18n.Tf("Too short: %s.", some(bad, 3)))
	}
}

func (e *eval) weakSignature(c *Chain, sub string) bool {
	var bad []string
	for _, cert := range slices.Concat(c.Certs, c.Fetched) {
		if trust.SelfSigned(cert) {
			continue // nobody checks the signature of a certificate on itself
		}
		switch cert.SignatureAlgorithm {
		case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
			bad = append(bad, fmt.Sprintf("%s (%s)", cn(cert), cert.SignatureAlgorithm))
		}
	}
	if len(bad) > 0 {
		e.add("cert.weak-signature", sub, i18n.Tf("Signed with a broken hash: %s.", some(bad, 3)))
	}
	return len(bad) > 0
}

func usages(c *x509.Certificate) []string {
	names := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageClientAuth: "client authentication", x509.ExtKeyUsageCodeSigning: "code signing", x509.ExtKeyUsageEmailProtection: "e-mail",
		x509.ExtKeyUsageTimeStamping: "time stamping", x509.ExtKeyUsageOCSPSigning: "OCSP signing",
	}
	var out []string
	for _, u := range c.ExtKeyUsage {
		if n := names[u]; n != "" {
			out = append(out, n)
		} else {
			out = append(out, fmt.Sprintf("usage %d", u))
		}
	}
	for _, id := range c.UnknownExtKeyUsage {
		out = append(out, id.String())
	}
	return out
}

// limits are the longest validity of public certificates by day of issue
// (Baseline Requirements, section 6.3.2).
var limits = []struct {
	from time.Time
	days int
}{
	{time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC), 47},
	{time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC), 100},
	{time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), 200},
	{time.Date(2020, 9, 1, 0, 0, 0, 0, time.UTC), 398},
}

func limitAt(issued time.Time) int {
	for _, l := range limits {
		if !issued.Before(l.from) {
			return l.days
		}
	}
	return 0
}

func (e *eval) lifetime(leaf *x509.Certificate, sub string) {
	limit := limitAt(leaf.NotBefore)
	// The last second counts as part of the validity.
	life := leaf.NotAfter.Sub(leaf.NotBefore) + time.Second
	if limit == 0 || life <= time.Duration(limit)*24*time.Hour {
		return
	}
	f := e.add("cert.lifetime-too-long", sub, i18n.Tf("Issued on %s for %d days; the limit on that day was %d.", day(leaf.NotBefore), int(life.Hours()/24), limit))
	if life > 398*24*time.Hour {
		f.Severity = high
		f.Clients = []string{"Chrome", "Safari"}
		f.Evidence += " " + i18n.T("Chrome and Apple reject anything above 398 days.")
	}
}

// faults say why a path that reaches a root is still refused.
var faults = map[trust.Fault]string{
	trust.FaultSignature: i18n.N("%s is named as the issuer, but the signature was not made with its key."),
	trust.FaultNotCA:     i18n.N("%s signed the certificate below it, but is not allowed to act as a CA."),
	trust.FaultDepth:     i18n.N("There are more CAs below %s than it allows."),
	trust.FaultNames:     i18n.N("%s may only issue certificates for certain names, and this one is not among them."),
	trust.FaultUsage:     i18n.N("%s may not issue certificates for servers."),
}

// trust judges the path to the roots.
func (e *eval) trust(c *Chain, sub string, weakSignature bool) {
	leaf := c.Leaf()
	// This counts next to an expired certificate as well: renewing only that
	// one leaves the chain broken.
	over := func(ca *x509.Certificate) bool { return e.Now.After(ca.NotAfter) }
	var expiredCA *x509.Certificate
	if i := slices.IndexFunc(c.Certs[1:], over); i >= 0 {
		expiredCA = c.Certs[1+i]
	}
	works := c.Sent.Known() || c.Sent.Private
	if path := c.Sent.Best(); works && e.Now.After(leaf.NotAfter) && len(path) > 2 && slices.ContainsFunc(path[1:len(path)-1], over) {
		works = false // the path was judged for the last day of the certificate
	}
	switch {
	case expiredCA != nil:
		f := e.add("trust.expired-intermediate", sub, i18n.Tf("%s expired on %s.", cn(expiredCA), day(expiredCA.NotAfter)))
		if works { // like any other certificate that is sent for nothing
			f.Severity = info
			f.Evidence += " " + i18n.T("Another path works, so only old clients are affected.")
		} else {
			f.BreaksOn, f.Clients = expiredCA.NotAfter, everyone()
		}
	case !works && c.Fault != "":
		f := e.add("trust.untrusted", sub, i18n.Tf(faults[c.Fault], cn(c.Broken)))
		f.Remediation = i18n.T("Install the certificate and the intermediates exactly as the CA delivered them. If that is what the server sends, the CA has to issue the certificate again.")
	case !works && c.Missing != nil && (c.Full.Known() || c.Full.Private || c.KnownCA):
		e.add("trust.incomplete-chain", sub, i18n.Tf("The server sends %d certificate(s); the one of the issuer, %s, is missing.", len(c.Certs), issuerName(c.Missing)))
	case !works && !weakSignature:
		text := i18n.Tf("Issued by %s, which no root store contains.", issuerName(leaf))
		if c.Missing != nil && c.Missing != leaf {
			text = i18n.Tf("The chain ends at %s, which no root store contains.", issuerName(c.Missing))
		}
		e.add("trust.untrusted", sub, text)
	}
	if c.Full.Private {
		return // your own CA: the browsers' rules don't apply
	}
	// An expired certificate has to be renewed anyway; what is wrong with the
	// old one besides is no longer of interest.
	if c.Full.Known() && !e.Now.After(leaf.NotAfter) {
		e.stores(c, sub)
		e.p256(c, sub)
		if e.h.Target.HTTP() || e.h.File != "" {
			e.ct(c, sub)
		}
	}

	best := c.Full.Best()
	for i := 1; i < len(best)-1; i++ {
		if ca := best[i]; ca.NotAfter.Before(leaf.NotAfter) && e.Now.Before(ca.NotAfter) {
			f := e.add("trust.intermediate-expires-first", sub, i18n.Tf("%s expires on %s, the certificate itself on %s.", cn(ca), day(ca.NotAfter), day(leaf.NotAfter)))
			f.BreaksOn, f.Clients = ca.NotAfter, everyone()
			break
		}
	}
	e.order(c, sub)
}

// stores reports the vendors that don't accept a chain others accept.
func (e *eval) stores(c *Chain, sub string) {
	var who, why []string
	worst := medium
	leaf := c.Leaf()
	unknown := []string{}
	for _, v := range c.Full.Verdicts {
		if v.Trusted || v.Why == trust.PastEvent {
			continue
		}
		who = append(who, v.Store.Label())
		if v.Store != data.Microsoft {
			worst = critical
		}
		switch v.Why {
		case trust.IssuedTooLate:
			why = append(why, i18n.Tf("%s accepts certificates of %s only if they were issued by %s", v.Store.Label(), cn(v.Root()), day(v.IssuedUntil)))
		case trust.NameLimited:
			why = append(why, i18n.Tf("%s accepts %s only for certain domains", v.Store.Label(), cn(v.Root())))
		default:
			unknown = append(unknown, v.Store.Label())
		}
	}
	if len(who) == 0 {
		for _, v := range c.Full.Verdicts {
			renew := leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3)
			if e.Now.After(renew) {
				renew = e.Now
			}
			if v.IssuedUntil.IsZero() || !renew.After(v.IssuedUntil) {
				continue
			}
			text := i18n.Tf("%s accepts new certificates of %s only until %s; this one will be renewed around %s.", v.Store.Label(), cn(v.Root()), day(v.IssuedUntil), day(renew))
			if e.Now.After(v.IssuedUntil) {
				text = i18n.Tf("%s accepts only certificates of %s that were issued by %s. This one was, the next one will not be.", v.Store.Label(), cn(v.Root()), day(v.IssuedUntil))
			}
			f := e.add("trust.root-leaving", sub, text)
			f.Confidence = scanner.ConfidenceLikely
			break
		}
		return
	}
	if len(unknown) > 0 {
		why = append(why, i18n.Tf("there is no root for it in the list of %s", strings.Join(unknown, ", ")))
	}
	f := e.add("trust.browser-rejects", sub, i18n.Tf("Rejected by %s. %s.", strings.Join(who, ", "), strings.Join(why, "; ")))
	f.Severity, f.Clients = worst, who
	if !e.h.Target.HTTP() && e.h.File == "" {
		f.Severity = min(f.Severity, high) // no browser involved
	}
}

// p256 reports a P-256 CA in the chain.
func (e *eval) p256(c *Chain, sub string) {
	var hit *trust.Hit
	var windows time.Time
	for _, v := range c.Full.Verdicts {
		for _, h := range v.Hits {
			if h.Event.Secondary {
				windows = h.Event.Date
			} else if h.Event.Rule == "trust.p256-ca" && hit == nil {
				hit = &h
			}
		}
	}
	if hit == nil {
		return
	}
	leaf := c.Leaf()
	date := hit.Event.Date
	text := i18n.Tf("The CA certificate %s has a P-256 key.", cn(hit.CA))
	if trust.P256(leaf) {
		text += " " + i18n.T("(The server's own P-256 key is not the problem.)")
	}
	f := e.add("trust.p256-ca", sub, "")
	switch {
	case !e.Now.Before(date):
		f.Severity = critical
		f.BreaksOn, f.Clients = date, hit.Event.Clients
		text += " " + i18n.Tf("Browsers have rejected it since %s.", day(date))
	case leaf.NotAfter.Before(date):
		f.Severity = low
		text += " " + i18n.Tf("This certificate expires on %s, before that day, so the site keeps working if the next one comes from another chain.", day(leaf.NotAfter))
	default:
		f.BreaksOn, f.Clients = date, hit.Event.Clients
		text += " " + i18n.Tf("The certificate would be valid until %s, but %d day(s) from now browsers stop accepting it.", day(leaf.NotAfter), days(e.Now, date))
	}
	if !windows.IsZero() && f.Severity > low {
		text += " " + i18n.Tf("Windows is reported to remove such roots already on %s (information from other CAs, not from Microsoft's own text).", day(windows))
	}
	if !hit.Issuing {
		f.Confidence = scanner.ConfidenceLikely
	}
	if !e.h.Target.HTTP() && e.h.File == "" {
		f.Severity = min(f.Severity, medium)
		f.Confidence = scanner.ConfidenceLikely
		text += " " + i18n.T("Programs other than browsers follow their own root list; Apple and Windows programs are affected.")
	}
	f.Evidence = scanner.SanitizeEvidence(text)
}

// ctStart is when Chrome began to require CT for new certificates.
var ctStart = time.Date(2018, 4, 30, 0, 0, 0, 0, time.UTC)

func (e *eval) ct(c *Chain, sub string) {
	leaf := c.Leaf()
	if leaf.NotBefore.Before(ctStart) || c.ChromeCT == "" && c.AppleCT == "" {
		return
	}
	var who []string
	problem := c.ChromeCT
	if c.ChromeCT != "" {
		who = append(who, "Chrome")
	}
	if c.AppleCT != "" {
		who = append(who, "Safari")
		if problem == "" {
			problem = c.AppleCT
		}
	}
	f := e.add("trust.ct", sub, i18n.Tf("%s: %s.", strings.Join(who, ", "), problem))
	f.Clients = who
	// With an old list a good log can look unknown.
	stale := e.Today.Sub(e.Data.LogListAt) > 70*24*time.Hour
	for _, s := range c.SCTs {
		stale = stale || s.Log == nil && s.Time.After(e.Data.LogListAt)
	}
	if stale {
		f.Confidence = scanner.ConfidenceReview
		f.Evidence += " " + i18n.Tf("The built-in log list is from %s; run padlockgo update and check again.", day(e.Data.LogListAt))
	}
}

// order looks at the sequence the server sends.
func (e *eval) order(c *Chain, sub string) {
	if len(c.Certs) < 2 {
		return
	}
	var extra []string
	wrong := false
	used := map[*x509.Certificate]bool{c.Certs[0]: true}
	at := 0
	for {
		next := -1
		for j, cand := range c.Certs {
			if !used[cand] && issued(cand, c.Certs[at]) {
				next = j
				break
			}
		}
		if next < 0 {
			break
		}
		wrong = wrong || next < at
		for _, between := range c.Certs[min(at, next)+1 : max(at, next)] {
			// Something that belongs to the path stands in between.
			wrong = wrong || !used[between] && partOf(between, c.Certs)
		}
		used[c.Certs[next]] = true
		at = next
	}
	for i, cert := range c.Certs {
		if i > 0 && (trust.SelfSigned(cert) || !used[cert]) {
			extra = append(extra, cn(cert))
		}
	}
	if wrong {
		var seq []string
		for _, cert := range c.Certs {
			seq = append(seq, cn(cert))
		}
		e.add("trust.chain-order", sub, i18n.Tf("Sent: %s.", strings.Join(seq, " → ")))
	}
	if len(extra) > 0 {
		e.add("trust.extra-certificates", sub, i18n.Tf("Not needed: %s.", some(extra, 4)))
	}
}

func issued(ca, c *x509.Certificate) bool {
	return !ca.Equal(c) && slices.Equal(ca.RawSubject, c.RawIssuer) &&
		(len(c.AuthorityKeyId) == 0 || len(ca.SubjectKeyId) == 0 || slices.Equal(c.AuthorityKeyId, ca.SubjectKeyId))
}

func partOf(c *x509.Certificate, all []*x509.Certificate) bool {
	return slices.ContainsFunc(all, func(o *x509.Certificate) bool { return issued(c, o) })
}
