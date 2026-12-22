// Package trust answers which browsers accept a certificate chain, and until
// when. It builds the chain up to the root for every store separately,
// because a server never sends the root and the root is what stores disagree
// about.
package trust

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Aycan214/padlockgo/internal/data"
)

// Why a store does not accept a chain.
type Why string

const (
	// Unknown: no path leads to a root of this store.
	Unknown Why = "unknown"
	// IssuedTooLate: the store stopped accepting new certificates of the root
	// before this one was issued.
	IssuedTooLate Why = "issued-too-late"
	// NameLimited: the root is only accepted for other names.
	NameLimited Why = "name-limited"
	// PastEvent: a dated change such as the end of P-256 CAs has come.
	PastEvent Why = "event"
)

// Hit is a dated change that affects a chain.
type Hit struct {
	Event data.Event
	// CA is the certificate that triggers it, Issuing whether it is the one
	// that signed the server certificate.
	CA      *x509.Certificate
	Issuing bool
}

// Verdict is what one store says about a certificate.
type Verdict struct {
	Store   data.Store
	Trusted bool
	Why     Why // set when not trusted
	// Chain is the best path, from the certificate to the root.
	Chain []*x509.Certificate
	// Hits are the dated changes on that path, soonest first.
	Hits []Hit
	// IssuedUntil: later certificates of this root won't be accepted.
	IssuedUntil time.Time
}

// Root is the last certificate of the chain, or nil.
func (v Verdict) Root() *x509.Certificate {
	if len(v.Chain) == 0 {
		return nil
	}
	return v.Chain[len(v.Chain)-1]
}

// Result is the answer of all stores.
type Result struct {
	Verdicts []Verdict
	// Private: the chain ends at a CA from --ca-file.
	Private bool
	// PrivateChain is that path.
	PrivateChain []*x509.Certificate
}

// TrustedBy counts the stores that accept the certificate.
func (r Result) TrustedBy() int {
	n := 0
	for _, v := range r.Verdicts {
		if v.Trusted {
			n++
		}
	}
	return n
}

// Known reports whether any store has a path to one of its roots, even if it
// rejects the certificate for another reason.
func (r Result) Known() bool {
	return slices.ContainsFunc(r.Verdicts, func(v Verdict) bool { return len(v.Chain) > 0 })
}

// Best is the chain to show: the one of the first store that has one.
func (r Result) Best() []*x509.Certificate {
	if r.Private {
		return r.PrivateChain
	}
	for _, v := range r.Verdicts {
		if v.Trusted {
			return v.Chain
		}
	}
	for _, v := range r.Verdicts {
		if len(v.Chain) > 0 {
			return v.Chain
		}
	}
	return nil
}

// Engine evaluates chains against a data bundle.
type Engine struct {
	bundle  *data.Bundle
	pools   map[data.Store]*x509.CertPool
	roots   map[string]*data.Root // by DER
	private *x509.CertPool
	extra   []*x509.Certificate
	events  []data.Event
}

// New prepares the stores. private are the CAs of --ca-file.
func New(b *data.Bundle, private []*x509.Certificate, events []data.Event) *Engine {
	e := &Engine{bundle: b, pools: map[data.Store]*x509.CertPool{}, roots: map[string]*data.Root{}, extra: private, events: events}
	for _, s := range data.Stores {
		e.pools[s] = x509.NewCertPool()
	}
	for i, r := range b.Roots {
		e.roots[string(r.DER)] = &b.Roots[i]
		for s := range r.Stores {
			e.pools[s].AddCert(r.Cert)
		}
	}
	if len(private) > 0 {
		e.private = x509.NewCertPool()
		for _, c := range private {
			e.private.AddCert(c)
		}
	}
	return e
}

// Evaluate checks leaf at a moment. The dates of the leaf itself are not
// judged here: at is moved into its validity, so that an expired certificate
// is not also called untrusted. issued is when it was issued, best taken from
// its oldest SCT.
func (e *Engine) Evaluate(leaf *x509.Certificate, others []*x509.Certificate, at, issued time.Time) Result {
	when := at
	if when.After(leaf.NotAfter) {
		when = leaf.NotAfter
	}
	if when.Before(leaf.NotBefore) {
		when = leaf.NotBefore
	}
	inter := x509.NewCertPool()
	for _, c := range others {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{Intermediates: inter, CurrentTime: when, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	var res Result
	if e.private != nil {
		opts.Roots = e.private
		chains, _ := leaf.Verify(opts)
		if i := slices.IndexFunc(chains, forServers); i >= 0 {
			res.Private, res.PrivateChain = true, chains[i]
		}
	}
	for _, s := range data.Stores {
		opts.Roots = e.pools[s]
		v := Verdict{Store: s, Why: Unknown}
		chains, _ := leaf.Verify(opts)
		if chains = slices.DeleteFunc(chains, func(c []*x509.Certificate) bool { return !forServers(c) }); len(chains) > 0 {
			v = e.best(s, leaf, chains, when, issued)
		}
		res.Verdicts = append(res.Verdicts, v)
	}
	return res
}

// best picks the path that lasts longest: a browser is content with any one
// that works.
func (e *Engine) best(s data.Store, leaf *x509.Certificate, chains [][]*x509.Certificate, at, issued time.Time) Verdict {
	var list []Verdict
	for _, c := range chains {
		v := Verdict{Store: s, Trusted: true, Chain: c}
		entry := e.roots[string(c[len(c)-1].Raw)].Stores[s]
		v.IssuedUntil = entry.IssuedUntil
		v.Hits = e.hits(s, c)
		switch {
		case !entry.IssuedUntil.IsZero() && issued.After(entry.IssuedUntil):
			v.Trusted, v.Why = false, IssuedTooLate
		case len(entry.Names) > 0 && !within(leaf, entry.Names):
			v.Trusted, v.Why = false, NameLimited
		case len(v.Hits) > 0 && !at.Before(v.Hits[0].Event.Date):
			v.Trusted, v.Why = false, PastEvent
		}
		list = append(list, v)
	}
	slices.SortStableFunc(list, func(a, b Verdict) int {
		if a.Trusted != b.Trusted {
			if a.Trusted {
				return -1
			}
			return 1
		}
		return cmp.Or(b.until().Compare(a.until()), b.renewUntil().Compare(a.renewUntil()), cmp.Compare(len(a.Chain), len(b.Chain)))
	})
	return list[0]
}

var forever = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

func (v Verdict) until() time.Time {
	if len(v.Hits) == 0 {
		return forever
	}
	return v.Hits[0].Event.Date
}

func (v Verdict) renewUntil() time.Time {
	if v.IssuedUntil.IsZero() {
		return forever
	}
	return v.IssuedUntil
}

func (e *Engine) hits(s data.Store, chain []*x509.Certificate) []Hit {
	var out []Hit
	for _, ev := range e.events {
		if !slices.Contains(ev.Stores, s) {
			continue
		}
		for i, c := range chain {
			if i == 0 || !P256(c) || ev.Condition == "root-key-p256" && i != len(chain)-1 {
				continue // the server's own key is not affected
			}
			if ev.Condition == "ca-key-p256" || ev.Condition == "root-key-p256" {
				out = append(out, Hit{Event: ev, CA: c, Issuing: i == 1})
				break
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Hit) int { return a.Event.Date.Compare(b.Event.Date) })
	return out
}

// P256 reports whether the certificate's own key is ECDSA on P-256.
func P256(c *x509.Certificate) bool {
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	return ok && k.Curve.Params().BitSize == 256
}

func within(leaf *x509.Certificate, allowed []string) bool {
	if len(leaf.DNSNames) == 0 {
		return false
	}
	for _, n := range leaf.DNSNames {
		if !slices.ContainsFunc(allowed, func(a string) bool {
			return strings.HasSuffix(strings.ToLower(n), strings.TrimPrefix(a, "*"))
		}) {
			return false
		}
	}
	return true
}

// SelfSigned reports whether a certificate signed itself.
func SelfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && (len(c.AuthorityKeyId) == 0 || len(c.SubjectKeyId) == 0 || bytes.Equal(c.AuthorityKeyId, c.SubjectKeyId))
}

// issuedBy compares names and, if both are there, key identifiers. It does
// not check the signature, so it also works for algorithms Go refuses.
func issuedBy(child, parent *x509.Certificate) bool {
	if !bytes.Equal(child.RawIssuer, parent.RawSubject) {
		return false
	}
	return len(child.AuthorityKeyId) == 0 || len(parent.SubjectKeyId) == 0 || bytes.Equal(child.AuthorityKeyId, parent.SubjectKeyId)
}

// Issuer finds the CA certificate that signed c among the others and the
// roots, or returns nil.
func (e *Engine) Issuer(c *x509.Certificate, others []*x509.Certificate) *x509.Certificate {
	for _, o := range append(slices.Clone(others), e.extra...) {
		if !o.Equal(c) && issuedBy(c, o) {
			return o
		}
	}
	for _, r := range e.bundle.Roots {
		if issuedBy(c, r.Cert) {
			return r.Cert
		}
	}
	return nil
}

// Missing walks up from leaf and returns the certificate whose issuer is
// neither among the others nor a root. nil means the path is complete.
func (e *Engine) Missing(leaf *x509.Certificate, others []*x509.Certificate) *x509.Certificate {
	c := leaf
	for range 10 {
		if SelfSigned(c) || e.isRoot(c) {
			return nil
		}
		next := e.Issuer(c, others)
		if next == nil {
			return c
		}
		c = next
	}
	return nil
}

// forServers reports whether every intermediate on the path may issue server
// certificates. The use of the server certificate itself has its own rule.
func forServers(chain []*x509.Certificate) bool {
	for _, c := range chain[1:max(1, len(chain)-1)] {
		if !servers(c) {
			return false
		}
	}
	return true
}

func servers(ca *x509.Certificate) bool {
	return len(ca.ExtKeyUsage)+len(ca.UnknownExtKeyUsage) == 0 || slices.ContainsFunc(ca.ExtKeyUsage, func(u x509.ExtKeyUsage) bool {
		return u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny
	})
}

// Fault is the reason why a complete path to a root does not count.
type Fault string

const (
	FaultNotCA     Fault = "not-ca"    // the issuer may not sign certificates
	FaultSignature Fault = "signature" // the issuer has the right name, but did not sign it
	FaultDepth     Fault = "depth"     // more CAs below it than it allows
	FaultNames     Fault = "names"     // the CA may only issue for other names
	FaultUsage     Fault = "usage"     // the CA may not issue server certificates
)

// Broken walks up from leaf like Missing. If the path reaches a root and is
// still not valid, it returns the CA at which it breaks and the reason.
func (e *Engine) Broken(leaf *x509.Certificate, others []*x509.Certificate) (*x509.Certificate, Fault) {
	var at *x509.Certificate
	var why Fault
	c := leaf
	for below := range 10 {
		if e.isRoot(c) {
			return at, why
		}
		ca := e.Issuer(c, others)
		if ca == nil || ca.Equal(c) {
			break // the path does not reach a root
		}
		if why == "" {
			if why = fault(leaf, c, ca, below, e.isRoot(ca)); why != "" {
				at = ca
			}
		}
		c = ca
	}
	return nil, ""
}

// fault checks one step: ca signed child and has below CAs beneath it.
func fault(leaf, child, ca *x509.Certificate, below int, root bool) Fault {
	var weak x509.InsecureAlgorithmError
	err := ca.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature)
	switch {
	case err != nil && !errors.As(err, &weak) && !errors.Is(err, x509.ErrUnsupportedAlgorithm):
		return FaultSignature
	case ca.Version >= 3 && (!ca.BasicConstraintsValid || !ca.IsCA) || ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCertSign == 0:
		return FaultNotCA
	case ca.BasicConstraintsValid && ca.MaxPathLen >= 0 && (ca.MaxPathLen > 0 || ca.MaxPathLenZero) && below > ca.MaxPathLen:
		return FaultDepth
	case !root && !servers(ca):
		return FaultUsage
	}
	under := func(name string, list []string) bool {
		return slices.ContainsFunc(list, func(d string) bool {
			d, name = strings.ToLower(strings.TrimPrefix(d, ".")), strings.ToLower(name)
			return d == "" || name == d || strings.HasSuffix(name, "."+d)
		})
	}
	for _, n := range leaf.DNSNames {
		if len(ca.PermittedDNSDomains) > 0 && !under(n, ca.PermittedDNSDomains) || under(n, ca.ExcludedDNSDomains) {
			return FaultNames
		}
	}
	return ""
}

func (e *Engine) isRoot(c *x509.Certificate) bool {
	_, ok := e.roots[string(c.Raw)]
	return ok || slices.ContainsFunc(e.extra, c.Equal)
}

// IsRoot reports whether c is a root of any store.
func (e *Engine) IsRoot(c *x509.Certificate) bool { return e.isRoot(c) }
