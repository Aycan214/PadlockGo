package rules

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/padlockgo/internal/data"
	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/testpki"
	"github.com/Aycan214/padlockgo/internal/tlswire"
	"github.com/Aycan214/padlockgo/internal/trust"
)

var (
	now = testpki.Now

	root  = testpki.Root("Good Root", testpki.P384)
	inter = root.CA("Good CA", testpki.P384)
	// p256CA hangs below a P-384 root, so only the CA between is affected.
	p256CA = root.CA("P-256 CA", testpki.P256)

	p256Date = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
)

const (
	host   = "www.example.com"
	gcm    = 0xC02B
	cbc    = 0xC013
	rsaGCM = 0x009C
	rc4    = 0x0005
	des3   = 0x000A
	dheGCM = 0x009E
)

// chainOf does what the coordinator does, without a network.
func chainOf(b *data.Bundle, private []*x509.Certificate, at time.Time, fetched []*testpki.Pair, sent ...*testpki.Pair) Chain {
	var c Chain
	for _, p := range sent {
		c.Certs = append(c.Certs, p.Cert)
	}
	for _, p := range fetched {
		c.Fetched = append(c.Fetched, p.Cert)
	}
	e := trust.New(b, private, data.Events())
	leaf := c.Certs[0]
	c.Sent = e.Evaluate(leaf, c.Certs[1:], at, leaf.NotBefore)
	c.Full = e.Evaluate(leaf, slices.Concat(c.Certs[1:], c.Fetched), at, leaf.NotBefore)
	c.Missing = e.Missing(leaf, c.Certs[1:])
	c.Broken, c.Fault = e.Broken(leaf, slices.Concat(c.Certs[1:], c.Fetched))
	c.Revocation.State, c.CAANames = facts.No, []string{"good.example"}
	return c
}

// world is one healthy server. Every example below changes one thing in it.
type world struct {
	*Input
	h       *Host
	bundle  *data.Bundle
	private []*x509.Certificate
	fetched []*testpki.Pair
}

func newHost(name string) *Host {
	yes, no := facts.Yes, facts.No
	return &Host{Endpoint: &facts.Endpoint{
		Target: facts.Target{Scheme: "https", Host: name, Port: 443, Origin: facts.Given}, Status: facts.StatusOK,
		TLS: &facts.TLS{
			Versions: map[uint16]facts.State{tlswire.SSL30: no, tlswire.TLS10: no, tlswire.TLS11: no, tlswire.TLS12: yes, tlswire.TLS13: yes},
			Suites:   map[uint16][]uint16{tlswire.TLS12: {gcm}, tlswire.TLS13: {0x1301}},
			Groups:   []uint16{0x11EC, 0x001D}, PostQuantum: yes, SecureReneg: yes, Compression: no,
		},
		Web: &facts.Web{PlainState: yes,
			Plain:  []facts.Hop{{URL: "http://" + name + "/", Status: 301, Location: "https://" + name + "/"}, {URL: "https://" + name + "/", Status: 200}},
			Secure: []facts.Hop{{URL: "https://" + name + "/", Status: 200, HSTS: []string{"max-age=31536000; includeSubDomains"}}}},
		DNS: &facts.DNS{CAAState: yes, CAADomain: "example.com", CAA: []facts.CAA{{Tag: "issue", Value: "good.example"}}},
	}}
}

func healthy() *world {
	w := &world{bundle: testpki.Bundle(root), h: newHost(host)}
	w.Input = &Input{Now: now, Today: now, Data: w.bundle, Events: data.Events(), Hosts: []*Host{w.h}}
	w.send(inter.Leaf([]string{host}), inter)
	return w
}

// send makes the server use this chain.
func (w *world) send(certs ...*testpki.Pair) *Chain {
	w.h.Chains = []Chain{chainOf(w.bundle, w.private, w.Now, w.fetched, certs...)}
	w.h.TLS.Chains = []facts.Chain{w.h.Chains[0].Chain}
	return &w.h.Chains[0]
}

func (w *world) leaf(opts ...testpki.Option) *Chain {
	return w.send(inter.Leaf([]string{host}, opts...), inter)
}

func (w *world) file() {
	w.h.File, w.h.Target = "chain.pem", facts.Target{Scheme: "file", Host: "chain.pem"}
	w.h.Web, w.h.DNS = nil, nil
}

func (w *world) hsts(v string) { w.h.Web.Secure[0].HSTS = []string{v} }

// dh lets the server use the prime, with the given bits of its last byte
// turned over.
func (w *world) dh(prime string, add byte) {
	p, err := hex.DecodeString(prime)
	if err != nil {
		panic(err)
	}
	p[len(p)-1] ^= add
	w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, dheGCM}
	w.h.TLS.DHBits, w.h.TLS.DHPrime = 8*len(p), p
}

func (w *world) noTLS() {
	w.h.TLS, w.h.Chains, w.h.DNS = nil, nil, nil
	w.h.Status, w.h.Reason = facts.StatusUnreachable, "the connection was refused; nothing listens on this port"
	w.h.Web = &facts.Web{PlainState: facts.Yes, Plain: []facts.Hop{{URL: "http://" + host + "/", Status: 200}}}
}

// oldSuites leaves TLS 1.2 with these ciphers.
func (w *world) oldSuites(ids ...uint16) {
	w.h.TLS.Versions[tlswire.TLS13] = facts.No
	w.h.TLS.Suites = map[uint16][]uint16{tlswire.TLS12: ids}
}

func (w *world) plainOnly(scheme string, port int) {
	w.noTLS()
	w.h.Target.Scheme, w.h.Target.Port = scheme, port
	w.h.Status, w.h.Reason, w.h.Web = facts.StatusNoTLS, "the server does not offer STARTTLS", nil
	w.h.Servers = []facts.Server{{Err: w.h.Reason, PlainOnly: true}}
}

func (w *world) parent(header string) {
	p := newHost("example.com")
	p.Chains = []Chain{chainOf(w.bundle, nil, now, nil, inter.Leaf([]string{"example.com"}), inter)}
	p.Web.Secure[0].HSTS = []string{header}
	w.Hosts = append(w.Hosts, p)
}

func (w *world) servers(certs ...*testpki.Pair) {
	for i, c := range certs {
		s := facts.Server{Addr: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})}
		if c == nil {
			s.Err, s.Down = "the connection timed out", true
		} else {
			s.Chain = facts.Chain{Certs: []*x509.Certificate{c.Cert}}
		}
		w.h.Servers = append(w.h.Servers, s)
	}
}

func usage(u ...x509.ExtKeyUsage) testpki.Option {
	return func(c *x509.Certificate) { c.ExtKeyUsage = u }
}

func sha1(c *x509.Certificate) { c.SignatureAlgorithm = x509.SHA1WithRSA }

const (
	critical_ = scanner.SeverityCritical
	high_     = scanner.SeverityHigh
	medium_   = scanner.SeverityMedium
	low_      = scanner.SeverityLow
	info_     = scanner.SeverityInfo
)

type example struct {
	name string
	sev  scanner.Severity
	make func(*world)
}

// examples has, for every rule, situations in which it must speak (hit) and
// near misses in which it must not (miss).
var examples = map[string]struct{ hit, miss []example }{
	"cert.expired": {
		hit: []example{{"yesterday", critical_, func(w *world) { w.leaf(testpki.Until(now.Add(-testpki.Day), 90)) }},
			{"seen from a later day", critical_, func(w *world) { w.Now = now.AddDate(1, 0, 0); w.leaf() }}},
		miss: []example{{"tomorrow", 0, func(w *world) { w.leaf(testpki.Until(now.Add(testpki.Day), 90)) }}},
	},
	"cert.not-yet-valid": {
		hit:  []example{{"in two hours", critical_, func(w *world) { w.leaf(testpki.Valid(now.Add(2*time.Hour), 90)) }}},
		miss: []example{{"for a minute", 0, func(w *world) { w.leaf(testpki.Valid(now.Add(-time.Minute), 90)) }}},
	},
	"cert.name-mismatch": {
		hit: []example{
			{"other name", critical_, func(w *world) { w.send(inter.Leaf([]string{"example.org"}), inter) }},
			{"wildcard one level too high", critical_, func(w *world) {
				w.h.Target.Host = "a.b.example.com"
				w.send(inter.Leaf([]string{"*.example.com"}), inter)
			}},
			{"found in the logs", high_, func(w *world) {
				w.h.Target.Origin = facts.FromCT
				w.send(inter.Leaf([]string{"example.org"}), inter)
			}},
			{"localhost", info_, func(w *world) {
				w.h.Target.Host = "localhost"
				w.send(inter.Leaf([]string{"example.org"}), inter)
			}},
		},
		miss: []example{
			{"wildcard", 0, func(w *world) { w.send(inter.Leaf([]string{"*.example.com"}), inter) }},
			{"capitals", 0, func(w *world) { w.send(inter.Leaf([]string{"WWW.Example.com"}), inter) }},
			{"file", 0, func(w *world) { w.file(); w.send(inter.Leaf([]string{"example.org"}), inter) }},
		},
	},
	"cert.self-signed": {
		hit: []example{
			{"public host", high_, func(w *world) { w.send(testpki.SelfSigned([]string{host})) }},
			{"localhost", info_, func(w *world) { w.h.Target.Host = "localhost"; w.send(testpki.SelfSigned([]string{"localhost"})) }},
		},
		miss: []example{{"named with --ca-file", 0, func(w *world) {
			s := testpki.SelfSigned([]string{host}, func(c *x509.Certificate) { c.IsCA = true })
			w.private = []*x509.Certificate{s.Cert}
			w.send(s)
		}}},
	},
	"cert.no-san": {
		hit: []example{{"only a common name", high_, func(w *world) {
			w.leaf(func(c *x509.Certificate) { c.DNSNames, c.Subject.CommonName = nil, host })
		}}},
		miss: []example{{"no common name", 0, func(w *world) { w.leaf(func(c *x509.Certificate) { c.Subject = pkix.Name{} }) }}},
	},
	"cert.weak-key": {
		hit: []example{
			{"RSA 1024", high_, func(w *world) { w.send(inter.LeafKey(testpki.RSA1024, []string{host}), inter) }},
			{"P-224", high_, func(w *world) { w.send(inter.LeafKey(testpki.P224, []string{host}), inter) }},
		},
		miss: []example{
			{"RSA 2048", 0, func(w *world) { w.send(inter.LeafKey(testpki.RSA2048, []string{host}), inter) }},
			{"short root in the chain", 0, func(w *world) {
				w.send(inter.Leaf([]string{host}), inter, testpki.Root("Old", testpki.RSA1024))
			}},
		},
	},
	"cert.weak-signature": {
		hit: []example{{"SHA-1", high_, func(w *world) {
			old := testpki.Root("RSA Root", testpki.RSA2048)
			w.bundle = testpki.Bundle(old)
			w.send(old.Leaf([]string{host}, sha1))
		}}},
		miss: []example{{"SHA-1 root", 0, func(w *world) {
			old := testpki.Root("RSA Root", testpki.RSA2048, sha1)
			w.bundle = testpki.Bundle(old)
			w.send(old.Leaf([]string{host}), old)
		}}},
	},
	"cert.lifetime-too-long": {
		hit: []example{
			{"201 days", medium_, func(w *world) { w.leaf(testpki.Valid(now.Add(-testpki.Day), 201)) }},
			{"400 days", high_, func(w *world) { w.leaf(testpki.Valid(now.Add(-testpki.Day), 400)) }},
		},
		miss: []example{
			{"200 days", 0, func(w *world) { w.leaf(testpki.Valid(now.Add(-testpki.Day), 200)) }},
			{"398 days from before the change", 0, func(w *world) { w.leaf(testpki.Valid(time.Date(2026, 3, 14, 0, 0, 0, 0, time.UTC), 398)) }},
			{"own CA", 0, func(w *world) {
				own := testpki.Root("Own CA", testpki.P256)
				w.private = []*x509.Certificate{own.Cert}
				w.send(own.Leaf([]string{host}, testpki.Valid(now.Add(-testpki.Day), 3650)))
			}},
		},
	},
	"cert.no-server-auth": {
		hit:  []example{{"client only", high_, func(w *world) { w.leaf(usage(x509.ExtKeyUsageClientAuth)) }}},
		miss: []example{{"both", 0, func(w *world) { w.leaf(usage(x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth)) }}, {"no restriction", 0, func(w *world) { w.leaf(usage()) }}},
	},
	"cert.key-mismatch": {
		hit:  []example{{"file", critical_, func(w *world) { w.file(); w.h.KeyMismatch = true }}},
		miss: []example{{"file", 0, func(w *world) { w.file() }}},
	},
	"trust.untrusted": {
		hit: []example{
			{"unknown root", high_, func(w *world) {
				other := testpki.Root("Unknown Root", testpki.P384)
				w.send(other.Leaf([]string{host}), other)
			}},
			{"CA for other names", high_, func(w *world) {
				ca := root.CA("Limited CA", testpki.P384, func(c *x509.Certificate) {
					c.PermittedDNSDomains, c.PermittedDNSDomainsCritical = []string{"example.org"}, true
				})
				w.send(ca.Leaf([]string{host}), ca)
			}},
			{"unknown root not sent", high_, func(w *world) { w.send(testpki.Root("Unknown Root", testpki.P384).Leaf([]string{host})) }},
		},
		miss: []example{
			{"own CA", 0, func(w *world) {
				own := testpki.Root("Own CA", testpki.P256)
				w.private = []*x509.Certificate{own.Cert}
				w.send(own.Leaf([]string{host}))
			}},
			{"self-signed is its own finding", 0, func(w *world) { w.send(testpki.SelfSigned([]string{host})) }},
			{"expired is not untrusted", 0, func(w *world) { w.leaf(testpki.Until(now.Add(-testpki.Day), 90)) }},
		},
	},
	"trust.browser-rejects": {
		hit: []example{
			{"not in Chrome", critical_, func(w *world) { delete(w.bundle.Roots[0].Stores, data.Chrome); w.leaf() }},
			{"not in Windows", medium_, func(w *world) { delete(w.bundle.Roots[0].Stores, data.Microsoft); w.leaf() }},
			{"issued too late for Firefox", critical_, func(w *world) {
				w.bundle.Roots[0].Stores[data.Mozilla] = data.Entry{IssuedUntil: now.Add(-20 * testpki.Day)}
				w.leaf()
			}},
			{"limited to other names", critical_, func(w *world) {
				w.bundle.Roots[0].Stores[data.Apple] = data.Entry{Names: []string{"*.tr"}}
				w.leaf()
			}},
		},
		miss: []example{
			{"issued in time", 0, func(w *world) {
				w.bundle.Roots[0].Stores[data.Mozilla] = data.Entry{IssuedUntil: now.Add(-5 * testpki.Day)}
				w.leaf()
			}},
			{"within the names", 0, func(w *world) {
				w.bundle.Roots[0].Stores[data.Apple] = data.Entry{Names: []string{"*.com"}}
				w.leaf()
			}},
		},
	},
	"trust.p256-ca": {
		hit: []example{
			{"runs past the day", high_, func(w *world) {
				w.send(p256CA.Leaf([]string{host}, testpki.Until(p256Date.Add(time.Hour), 90)), p256CA)
			}},
			{"expires before", low_, func(w *world) {
				w.send(p256CA.Leaf([]string{host}, testpki.Until(p256Date.Add(-time.Hour), 90)), p256CA)
			}},
			{"on the day", critical_, func(w *world) {
				w.Now = p256Date
				w.send(p256CA.Leaf([]string{host}, testpki.Until(p256Date.Add(40*testpki.Day), 90)), p256CA)
			}},
			{"one second before", high_, func(w *world) {
				w.Now = p256Date.Add(-time.Second)
				w.send(p256CA.Leaf([]string{host}, testpki.Until(p256Date.Add(40*testpki.Day), 90)), p256CA)
			}},
			{"root on P-256", high_, func(w *world) {
				r := testpki.Root("P-256 Root", testpki.P256)
				ca := r.CA("P-384 CA", testpki.P384)
				w.bundle = testpki.Bundle(r)
				w.send(ca.Leaf([]string{host}, testpki.Until(p256Date.Add(time.Hour), 90)), ca)
			}},
			{"mail server", medium_, func(w *world) {
				w.h.Target.Scheme, w.h.Target.Port, w.h.Web = "imap", 143, nil
				w.send(p256CA.Leaf([]string{host}, testpki.Until(p256Date.Add(time.Hour), 90)), p256CA)
			}},
		},
		miss: []example{
			{"only the server's key", 0, func(w *world) { w.leaf(testpki.Until(p256Date.Add(time.Hour), 90)) }},
			{"own CA", 0, func(w *world) {
				own := testpki.Root("Own CA", testpki.P256)
				w.private = []*x509.Certificate{own.Cert}
				w.send(own.Leaf([]string{host}, testpki.Until(p256Date.Add(time.Hour), 90)))
			}},
			{"second path without P-256", 0, func(w *world) {
				// The same CA key is certified by a P-256 and a P-384 root.
				weak := testpki.Root("P-256 Root", testpki.P256)
				key := testpki.NewKey(testpki.P384)
				tmpl := func() *x509.Certificate {
					return &x509.Certificate{Subject: pkix.Name{CommonName: "Cross CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(3, 0, 0)}
				}
				a, b := testpki.Make(tmpl(), weak, key), testpki.Make(tmpl(), root, key)
				w.bundle = testpki.Bundle(weak, root)
				w.send(a.Leaf([]string{host}, testpki.Until(p256Date.Add(time.Hour), 90)), a, b)
			}},
		},
	},
	"trust.root-leaving": {
		hit: []example{{"renewal after the last day", low_, func(w *world) {
			w.bundle.Roots[0].Stores[data.Chrome] = data.Entry{IssuedUntil: now.Add(10 * testpki.Day)}
			w.leaf()
		}}, {"the last day has passed since", low_, func(w *world) { // www.python.org, December 2026
			w.bundle.Roots[0].Stores[data.Chrome] = data.Entry{IssuedUntil: now.Add(-3 * testpki.Day)}
			w.send(root.Leaf([]string{host}, testpki.Valid(now.Add(-60*testpki.Day), 90)))
		}}},
		miss: []example{{"far away", 0, func(w *world) {
			w.bundle.Roots[0].Stores[data.Chrome] = data.Entry{IssuedUntil: now.Add(100 * testpki.Day)}
			w.leaf()
		}}},
	},
	"trust.incomplete-chain": {
		hit: []example{
			{"found through AIA", high_, func(w *world) { w.fetched = []*testpki.Pair{inter}; w.send(inter.Leaf([]string{host})) }},
			{"known by name", high_, func(w *world) { w.send(inter.Leaf([]string{host})).KnownCA = true }},
		},
		miss: []example{{"signed by the root", 0, func(w *world) { w.send(root.Leaf([]string{host})) }}},
	},
	"trust.expired-intermediate": {
		hit: []example{
			{"only path", high_, func(w *world) {
				old := root.CA("Expired CA", testpki.P384, testpki.Until(now.Add(-testpki.Day), 365))
				w.send(old.Leaf([]string{host}), old)
			}},
			// Whoever renews only the certificate still has a broken chain.
			{"the certificate as well", high_, func(w *world) {
				old := root.CA("Expired CA", testpki.P384, testpki.Until(now.Add(-testpki.Day), 365))
				w.send(old.Leaf([]string{host}, testpki.Until(now.Add(-2*testpki.Day), 90)), old)
			}},
			{"another path works", info_, func(w *world) {
				w.send(inter.Leaf([]string{host}), inter, root.CA("Expired CA", testpki.P384, testpki.Until(now.Add(-testpki.Day), 365)))
			}},
			{"another path works, the certificate is over", info_, func(w *world) {
				w.send(inter.Leaf([]string{host}, testpki.Until(now.Add(-2*testpki.Day), 90)), inter, root.CA("Expired CA", testpki.P384, testpki.Until(now.Add(-testpki.Day), 365)))
			}},
		},
		miss: []example{{"expires tomorrow", 0, func(w *world) {
			ca := root.CA("Old CA", testpki.P384, testpki.Until(now.Add(testpki.Day), 365))
			w.send(ca.Leaf([]string{host}), ca)
		}}},
	},
	"trust.intermediate-expires-first": {
		hit: []example{{"a month earlier", medium_, func(w *world) {
			ca := root.CA("Old CA", testpki.P384, testpki.Until(now.Add(40*testpki.Day), 365))
			w.send(ca.Leaf([]string{host}), ca)
		}}},
		miss: []example{{"a month later", 0, func(w *world) {
			ca := root.CA("Old CA", testpki.P384, testpki.Until(now.Add(110*testpki.Day), 365))
			w.send(ca.Leaf([]string{host}), ca)
		}}},
	},
	"trust.chain-order": {
		hit:  []example{{"reversed", low_, func(w *world) { sub := inter.CA("Sub CA", testpki.P384); w.send(sub.Leaf([]string{host}), inter, sub) }}},
		miss: []example{{"in order", 0, func(w *world) { sub := inter.CA("Sub CA", testpki.P384); w.send(sub.Leaf([]string{host}), sub, inter) }}},
	},
	"trust.extra-certificates": {
		hit: []example{
			{"root", info_, func(w *world) { w.send(inter.Leaf([]string{host}), inter, root) }},
			{"unrelated", info_, func(w *world) { w.send(inter.Leaf([]string{host}), inter, root.CA("Other CA", testpki.P384)) }},
		},
		miss: []example{{"two intermediates", 0, func(w *world) { sub := inter.CA("Sub CA", testpki.P384); w.send(sub.Leaf([]string{host}), sub, inter) }}},
	},
	"trust.revoked": {
		hit: []example{{"key leaked", critical_, func(w *world) {
			w.h.Chains[0].Revocation = facts.Revocation{State: facts.Yes, When: now.Add(-testpki.Day), Reason: "key compromise"}
		}}},
		miss: []example{{"list not available", 0, func(w *world) { w.h.Chains[0].Revocation = facts.Revocation{State: facts.Unknown} }}},
	},
	"trust.ct": {
		hit: []example{{"none", high_, func(w *world) { w.h.Chains[0].ChromeCT = "it carries no timestamp (SCT) at all" }}},
		miss: []example{
			{"expired, so its logs may have closed", 0, func(w *world) { // sha384.badssl.com
				w.leaf(testpki.Valid(now.Add(-200*testpki.Day), 90)).ChromeCT = "0 valid timestamp(s), 3 needed"
			}},
			{"mail server", 0, func(w *world) {
				w.h.Target.Scheme, w.h.Target.Port, w.h.Web = "smtp", 25, nil
				w.h.Chains[0].ChromeCT = "it carries no timestamp (SCT) at all"
			}},
			{"own CA", 0, func(w *world) {
				own := testpki.Root("Own CA", testpki.P256)
				w.private = []*x509.Certificate{own.Cert}
				w.send(own.Leaf([]string{host})).ChromeCT = "it carries no timestamp (SCT) at all"
			}},
		},
	},
	"renewal.expires-soon": {
		hit: []example{
			{"20 of 90 days", medium_, func(w *world) { w.leaf(testpki.Until(now.Add(20*testpki.Day), 90)) }},
			{"5 of 90 days", high_, func(w *world) { w.leaf(testpki.Until(now.Add(5*testpki.Day), 90)) }},
			{"one of 6 days", medium_, func(w *world) { w.leaf(testpki.Until(now.Add(testpki.Day), 6)) }},
		},
		miss: []example{
			{"22 of 90 days", 0, func(w *world) { w.leaf(testpki.Until(now.Add(22*testpki.Day), 90)) }},
			{"2 of 6 days", 0, func(w *world) { w.leaf(testpki.Until(now.Add(2*testpki.Day), 6)) }},
			{"expired already", 0, func(w *world) { w.leaf(testpki.Until(now.Add(-testpki.Day), 90)) }},
		},
	},
	"renewal.overdue": {
		hit: []example{{"since yesterday", medium_, func(w *world) {
			w.leaf(testpki.Until(now.Add(28*testpki.Day), 90)).Window = facts.Window{State: facts.Yes, Start: now.Add(-3 * testpki.Day), End: now.Add(-testpki.Day)}
		}}},
		miss: []example{
			{"open window", 0, func(w *world) {
				w.leaf(testpki.Until(now.Add(28*testpki.Day), 90)).Window = facts.Window{State: facts.Yes, Start: now.Add(-3 * testpki.Day), End: now.Add(testpki.Day)}
			}},
			{"expiry says it already", 0, func(w *world) {
				w.leaf(testpki.Until(now.Add(10*testpki.Day), 90)).Window = facts.Window{State: facts.Yes, Start: now.Add(-20 * testpki.Day), End: now.Add(-15 * testpki.Day)}
			}},
		},
	},
	"renewal.ca-asks-replacement": {
		hit: []example{{"a week after issue", high_, func(w *world) {
			w.h.Chains[0].Window = facts.Window{State: facts.Yes, Start: now.Add(-4 * testpki.Day), End: now.Add(-3 * testpki.Day), ExplanationURL: "https://ca.example/incident"}
		}}},
		miss: []example{{"normal time", 0, func(w *world) {
			w.h.Chains[0].Window = facts.Window{State: facts.Yes, Start: now.Add(50 * testpki.Day), End: now.Add(52 * testpki.Day)}
		}}},
	},
	"renewal.not-deployed": {
		hit: []example{{"newer in the logs", high_, func(w *world) {
			w.leaf(testpki.Until(now.Add(15*testpki.Day), 90))
			w.h.Newer = &facts.Issued{NotBefore: now.Add(-10 * testpki.Day), NotAfter: now.Add(80 * testpki.Day)}
		}}},
		miss: []example{
			{"spare certificate of a CDN", 0, func(w *world) {
				w.h.Newer = &facts.Issued{NotBefore: now.Add(-3 * testpki.Day), NotAfter: now.Add(87 * testpki.Day)}
			}},
			{"issued an hour ago", 0, func(w *world) {
				w.leaf(testpki.Until(now.Add(15*testpki.Day), 90))
				w.h.Newer = &facts.Issued{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * testpki.Day)}
			}},
		},
	},
	"renewal.caa-blocks": {
		hit: []example{
			{"other CA", high_, func(w *world) { w.h.DNS.CAA = []facts.CAA{{Tag: "issue", Value: "other.example"}} }},
			{"nobody", high_, func(w *world) { w.h.DNS.CAA = []facts.CAA{{Tag: "issue", Value: ";"}} }},
			{"wildcards", high_, func(w *world) {
				w.send(inter.Leaf([]string{"*.example.com"}), inter)
				w.h.DNS.CAA = []facts.CAA{{Tag: "issue", Value: "good.example"}, {Tag: "issuewild", Value: "other.example"}}
			}},
		},
		miss: []example{
			{"with parameters", 0, func(w *world) {
				w.h.DNS.CAA = []facts.CAA{{Tag: "issue", Value: "other.example"}, {Tag: "issue", Value: "Good.Example; validationmethods=dns-01"}}
			}},
			{"unknown CA", 0, func(w *world) {
				w.h.Chains[0].CAANames = nil
				w.h.DNS.CAA = []facts.CAA{{Tag: "issue", Value: "other.example"}}
			}},
			{"only a contact", 0, func(w *world) { w.h.DNS.CAA = []facts.CAA{{Tag: "iodef", Value: "mailto:a@example.com"}} }},
			{"issuewild without a wildcard", 0, func(w *world) {
				w.h.DNS.CAA = []facts.CAA{{Tag: "issue", Value: "good.example"}, {Tag: "issuewild", Value: ";"}}
			}},
		},
	},
	"renewal.lifetime-shrinks": {
		hit:  []example{{"199 days", info_, func(w *world) { w.leaf(testpki.Valid(now.Add(-testpki.Day), 199)) }}},
		miss: []example{{"90 days", 0, func(w *world) { w.leaf(testpki.Valid(now.Add(-testpki.Day), 90)) }}},
	},
	"protocol.sslv2": {
		hit:  []example{{"on", high_, func(w *world) { w.h.TLS.Versions[tlswire.SSL20] = facts.Yes }}},
		miss: []example{{"unclear", 0, func(w *world) { w.h.TLS.Versions[tlswire.SSL20] = facts.Unknown }}},
	},
	"protocol.sslv3": {
		hit:  []example{{"on", high_, func(w *world) { w.h.TLS.Versions[tlswire.SSL30] = facts.Yes }}},
		miss: []example{{"unclear", 0, func(w *world) { w.h.TLS.Versions[tlswire.SSL30] = facts.Unknown }}},
	},
	"protocol.legacy-tls": {
		hit:  []example{{"TLS 1.0", medium_, func(w *world) { w.h.TLS.Versions[tlswire.TLS10] = facts.Yes }}},
		miss: []example{{"unclear", 0, func(w *world) { w.h.TLS.Versions[tlswire.TLS10] = facts.Unknown }}},
	},
	"protocol.legacy-only": {
		hit: []example{{"TLS 1.1", critical_, func(w *world) {
			w.h.TLS.Versions = map[uint16]facts.State{tlswire.TLS11: facts.Yes, tlswire.TLS12: facts.No, tlswire.TLS13: facts.No}
		}}},
		miss: []example{{"TLS 1.2 unclear", 0, func(w *world) {
			w.h.TLS.Versions = map[uint16]facts.State{tlswire.TLS11: facts.Yes, tlswire.TLS12: facts.Unknown, tlswire.TLS13: facts.No}
		}}},
	},
	"protocol.no-starttls": {
		hit: []example{
			{"mail server", high_, func(w *world) { w.plainOnly("smtp", 25) }},
			{"directory", high_, func(w *world) { w.plainOnly("ldap", 389) }},
		},
		miss: []example{
			{"other trouble before TLS", 0, func(w *world) { w.plainOnly("smtp", 25); w.h.Servers[0].PlainOnly = false }},
		},
	},
	"protocol.no-tls13": {
		hit:  []example{{"off", low_, func(w *world) { w.h.TLS.Versions[tlswire.TLS13] = facts.No }}},
		miss: []example{{"unclear", 0, func(w *world) { w.h.TLS.Versions[tlswire.TLS13] = facts.Unknown }}, {"nothing but 1.3", 0, func(w *world) { w.h.TLS.Versions[tlswire.TLS12] = facts.No }}},
	},
	"protocol.compression": {
		hit:  []example{{"on", medium_, func(w *world) { w.h.TLS.Compression = facts.Yes }}},
		miss: []example{{"not asked", 0, func(w *world) { w.h.TLS.Compression = facts.NotAsked }}},
	},
	"protocol.no-secure-renegotiation": {
		hit:  []example{{"missing", medium_, func(w *world) { w.h.TLS.SecureReneg = facts.No }}},
		miss: []example{{"TLS 1.3 only", 0, func(w *world) { w.h.TLS.SecureReneg = facts.NotAsked }}},
	},
	"cipher.broken": {
		hit:  []example{{"RC4", high_, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, rc4} }}},
		miss: []example{{"CBC", 0, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, cbc} }}},
	},
	"cipher.legacy-only": {
		hit: []example{
			{"only DHE", critical_, func(w *world) { w.oldSuites(0x009e, 0x009f) }},
			{"only CBC with SHA-2", critical_, func(w *world) { w.oldSuites(0xc027, 0xc028, 0x003c) }},
		},
		miss: []example{
			{"RSA is old, but browsers still have it", 0, func(w *world) { w.oldSuites(0x009e, 0x009c) }},
			{"ECDHE with CBC", 0, func(w *world) { w.oldSuites(0x009e, 0xc013) }},
			{"TLS 1.3 saves it", 0, func(w *world) { w.oldSuites(0x009e); w.h.TLS.Versions[tlswire.TLS13] = facts.Yes }},
			{"TLS 1.3 unclear", 0, func(w *world) { w.oldSuites(0x009e); w.h.TLS.Versions[tlswire.TLS13] = facts.Unknown }},
			{"the list is not complete", 0, func(w *world) { w.oldSuites(0x009e); w.h.Gaps = []facts.Gap{{What: "TLS 1.2 ciphers"}} }},
			{"no website", 0, func(w *world) { w.oldSuites(0x009e); w.h.Web = nil }},
		},
	},
	"cipher.3des": {
		hit:  []example{{"in TLS 1.0", medium_, func(w *world) { w.h.TLS.Suites[tlswire.TLS10] = []uint16{des3} }}},
		miss: []example{{"AES", 0, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, rsaGCM} }}},
	},
	"cipher.static-rsa": {
		hit: []example{
			{"besides better ones", low_, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, rsaGCM} }},
			{"the others are not known", low_, func(w *world) {
				w.h.TLS.Suites = map[uint16][]uint16{tlswire.TLS12: {rsaGCM}}
				w.h.TLS.Versions[tlswire.TLS13], w.h.TLS.Partial = facts.No, true
			}},
			{"nothing else", high_, func(w *world) {
				w.h.TLS.Suites = map[uint16][]uint16{tlswire.TLS12: {rsaGCM}}
				w.h.TLS.Versions[tlswire.TLS13] = facts.No
			}},
		},
		miss: []example{{"DHE", 0, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, dheGCM}; w.h.TLS.DHBits = 2048 }}},
	},
	"cipher.weak-dh": {
		hit: []example{
			{"1024 bits", high_, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, dheGCM}; w.h.TLS.DHBits = 1024 }},
			{"1536 bits", medium_, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, dheGCM}; w.h.TLS.DHBits = 1536 }},
		},
		miss: []example{
			{"2048 bits", 0, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, dheGCM}; w.h.TLS.DHBits = 2048 }},
			{"not a prime, which is worse", 0, func(w *world) { w.dh(ffdhe2048, 2); w.h.TLS.DHBits = 2047 }},
		},
	},
	"cipher.unsafe-dh": {
		hit: []example{
			{"not a safe prime", low_, func(w *world) { w.dh(rfc5114, 0) }},
			{"not a prime", high_, func(w *world) { w.dh(ffdhe2048, 2) }},
			{"not a prime and 2047 bits", high_, func(w *world) { w.dh(ffdhe2048, 2); w.h.TLS.DHBits = 2047 }},
		},
		miss: []example{{"RFC 7919", 0, func(w *world) { w.dh(ffdhe2048, 0) }}},
	},
	"cipher.dhe": {
		hit:  []example{{"2048 bits", low_, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, dheGCM}; w.h.TLS.DHBits = 2048 }}},
		miss: []example{{"weak-dh says it", 0, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, dheGCM}; w.h.TLS.DHBits = 1024 }}},
	},
	"cipher.no-aead": {
		hit: []example{{"only CBC", medium_, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{cbc} }}},
		miss: []example{{"one GCM", 0, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{cbc, gcm} }}, {"no TLS 1.2", 0, func(w *world) { delete(w.h.TLS.Suites, tlswire.TLS12) }},
			{"the others are not known", 0, func(w *world) { w.h.TLS.Suites[tlswire.TLS12], w.h.TLS.Partial = []uint16{cbc}, true }}},
	},
	"cipher.no-post-quantum": {
		hit: []example{{"X25519 only", low_, func(w *world) { w.h.TLS.PostQuantum, w.h.TLS.Groups = facts.No, []uint16{0x001D} }}},
		miss: []example{
			{"unclear", 0, func(w *world) { w.h.TLS.PostQuantum = facts.Unknown }},
			{"no TLS 1.3, said already", 0, func(w *world) { w.h.TLS.PostQuantum = facts.No; w.h.TLS.Versions[tlswire.TLS13] = facts.No }},
		},
	},
	"cipher.policy": {
		hit: []example{
			{"modern with TLS 1.2", low_, func(w *world) { w.Policy = "modern" }},
			{"intermediate with CBC", low_, func(w *world) { w.Policy = "intermediate"; w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, cbc} }},
		},
		miss: []example{
			{"not asked for", 0, func(w *world) { w.h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, cbc} }},
			{"intermediate", 0, func(w *world) { w.Policy = "intermediate" }},
			{"groups are not known", 0, func(w *world) {
				w.Policy = "intermediate"
				w.h.TLS.Groups, w.h.TLS.PostQuantum, w.h.TLS.Partial = []uint16{0x001D}, facts.Unknown, true
			}},
		},
	},
	"https.missing": {
		hit: []example{
			{"only HTTP", high_, func(w *world) { w.noTLS() }},
			{"443 filtered", high_, func(w *world) { w.noTLS(); w.h.Servers = []facts.Server{{Down: true, Silent: true}} }},
			{"redirect to a closed port", high_, func(w *world) {
				w.noTLS()
				w.h.Servers = []facts.Server{{Down: true}}
				w.h.Web.Plain = []facts.Hop{{URL: "http://" + host + "/", Status: 301, Location: "https://" + host + "/"}}
			}},
		},
		miss: []example{
			{"redirect to HTTPS that timed out", 0, func(w *world) { // mixed-form.badssl.com, December 2026
				w.noTLS()
				w.h.Servers = []facts.Server{{Down: true, Silent: true}}
				w.h.Web.Plain = []facts.Hop{{URL: "http://" + host + "/", Status: 301, Location: "https://" + host + "/"}}
			}},
			{"nothing answers", 0, func(w *world) { w.noTLS(); w.h.Web.PlainState, w.h.Web.Plain = facts.No, nil }},
			{"error page", 0, func(w *world) { w.noTLS(); w.h.Web.Plain[0].Status = 403 }},
		},
	},
	"https.no-redirect": {
		hit: []example{
			{"stays on HTTP", medium_, func(w *world) { w.h.Web.Plain = []facts.Hop{{URL: "http://" + host + "/", Status: 200}} }},
			{"redirects to HTTP", medium_, func(w *world) {
				w.h.Web.Plain = []facts.Hop{{URL: "http://" + host + "/", Status: 302, Location: "http://" + host + "/en"}, {URL: "http://" + host + "/en", Status: 200}}
			}},
		},
		miss: []example{
			{"port 80 closed", 0, func(w *world) { w.h.Web.PlainState, w.h.Web.Plain = facts.No, nil }},
			{"404 on port 80", 0, func(w *world) { w.h.Web.Plain = []facts.Hop{{URL: "http://" + host + "/", Status: 404}} }},
			{"HTTPS in the second step", 0, func(w *world) {
				w.h.Web.Plain = []facts.Hop{{URL: "http://" + host + "/", Status: 302, Location: "http://" + host + "/en"}, {URL: "http://" + host + "/en", Status: 301, Location: "https://" + host + "/en"}}
			}},
		},
	},
	"https.insecure-hop": {
		hit: []example{{"back to HTTP", high_, func(w *world) {
			w.h.Web.Secure[0].Status, w.h.Web.Secure[0].Location = 302, "http://"+host+"/login"
		}}},
		miss: []example{{"to another HTTPS page", 0, func(w *world) {
			w.h.Web.Secure[0].Status, w.h.Web.Secure[0].Location = 302, "https://"+host+"/login"
		}}},
	},
	"https.redirect-other-host": {
		hit:  []example{{"straight to the other name", low_, func(w *world) { w.h.Web.Plain[0].Location = "https://example.com/" }}},
		miss: []example{{"no HSTS to lose", 0, func(w *world) { w.h.Web.Plain[0].Location = "https://example.com/"; w.h.Web.Secure[0].HSTS = nil }}},
	},
	"https.hsts-missing": {
		hit: []example{{"no header", medium_, func(w *world) { w.h.Web.Secure[0].HSTS = nil }}},
		miss: []example{
			{"covered by the parent", 0, func(w *world) { w.h.Web.Secure[0].HSTS = nil; w.parent("max-age=31536000; includeSubDomains") }},
			{"certificate error comes first", 0, func(w *world) { w.h.Web.Secure[0].HSTS = nil; w.send(testpki.SelfSigned([]string{host})) }},
			{"no HTTP answer", 0, func(w *world) {
				w.h.Web.Secure[0] = facts.Hop{URL: "https://" + host + "/", Err: "no HTTP answer in time"}
			}},
		},
	},
	"https.hsts-short": {
		hit: []example{
			{"one day", low_, func(w *world) { w.hsts("max-age=86400") }},
			{"switched off", medium_, func(w *world) { w.hsts("max-age=0") }},
		},
		miss: []example{{"180 days", 0, func(w *world) { w.hsts("max-age=15552000") }}},
	},
	"https.hsts-invalid": {
		hit:  []example{{"no max-age", medium_, func(w *world) { w.hsts("includeSubDomains") }}, {"twice", medium_, func(w *world) { w.hsts("max-age=1; max-age=2") }}},
		miss: []example{{"quoted, unknown directive", 0, func(w *world) { w.hsts(`max-age="31536000"; foo=bar;`) }}},
	},
	"https.hsts-twice": {
		hit: []example{
			{"different", low_, func(w *world) { w.h.Web.Secure[0].HSTS = []string{"max-age=63072000", "max-age=0"} }},
			{"the same", scanner.SeverityInfo, func(w *world) { w.h.Web.Secure[0].HSTS = []string{"max-age=63072000", "max-age=63072000"} }},
		},
		miss: []example{{"once", 0, func(w *world) { w.hsts("max-age=63072000") }}},
	},
	"https.hsts-breaks-subdomain": {
		hit:  []example{{"parent covers it", high_, func(w *world) { w.noTLS(); w.parent("max-age=31536000; includeSubDomains") }}},
		miss: []example{{"parent does not", 0, func(w *world) { w.noTLS(); w.parent("max-age=31536000") }}},
	},
	"https.preload-not-eligible": {
		hit: []example{
			{"no subdomains", low_, func(w *world) { w.hsts("max-age=31536000; preload") }},
			{"too short", low_, func(w *world) { w.hsts("max-age=15552000; includeSubDomains; preload") }},
		},
		miss: []example{{"all met", 0, func(w *world) { w.hsts("max-age=63072000; includeSubDomains; preload") }}, {"did not ask", 0, func(w *world) { w.hsts("max-age=15552000") }}},
	},
	"dns.no-caa": {
		hit: []example{{"none", info_, func(w *world) { w.h.DNS.CAA = nil }}},
		miss: []example{
			{"lookup failed", 0, func(w *world) { w.h.DNS.CAA, w.h.DNS.CAAState = nil, facts.Unknown }},
			{"own CA", 0, func(w *world) {
				own := testpki.Root("Own CA", testpki.P256)
				w.private = []*x509.Certificate{own.Cert}
				w.send(own.Leaf([]string{host}))
				w.h.DNS.CAA = nil
			}},
		},
	},
	"dns.caa-invalid": {
		hit: []example{
			{"broken record", medium_, func(w *world) { w.h.DNS.CAAError = "the record can't be read" }},
			{"critical and unknown", medium_, func(w *world) { w.h.DNS.CAA = []facts.CAA{{Tag: "future", Critical: true}} }},
		},
		miss: []example{{"unknown but not critical", 0, func(w *world) {
			w.h.DNS.CAA = append(w.h.DNS.CAA, facts.CAA{Tag: "future"}, facts.CAA{Tag: "issue", Value: "good.example", Critical: true})
		}}},
	},
	"dns.dangling-cname": {
		hit: []example{{"alias to nothing", high_, func(w *world) {
			w.noTLS()
			w.h.Status, w.h.Web = facts.StatusNoDNS, nil
			w.h.DNS = &facts.DNS{CNAMEs: []string{"shop.gone.example"}, DanglingCNAME: "shop.gone.example"}
		}}},
		miss: []example{{"alias that works", 0, func(w *world) { w.h.DNS.CNAMEs = []string{"cdn.example"} }}},
	},
	"fleet.inconsistent": {
		hit: []example{
			{"one server not renewed", medium_, func(w *world) {
				w.servers(inter.Leaf([]string{host}), inter.Leaf([]string{host}, testpki.Until(now.Add(12*testpki.Day), 90)))
			}},
		},
		miss: []example{
			{"different and healthy", 0, func(w *world) {
				w.servers(inter.Leaf([]string{host}), inter.Leaf([]string{host}, testpki.Until(now.Add(50*testpki.Day), 90)))
			}},
			{"expired, which is a finding of its own", 0, func(w *world) {
				w.servers(inter.Leaf([]string{host}), inter.Leaf([]string{host}, testpki.Until(now.Add(-testpki.Day), 90)))
			}},
			{"RSA and ECDSA", 0, func(w *world) {
				w.servers(inter.Leaf([]string{host}), inter.LeafKey(testpki.RSA2048, []string{host}, testpki.Until(now.Add(12*testpki.Day), 90)))
			}},
		},
	},
	"fleet.address-down": {
		hit:  []example{{"one of two", medium_, func(w *world) { w.servers(inter.Leaf([]string{host}), nil) }}},
		miss: []example{{"both up", 0, func(w *world) { l := inter.Leaf([]string{host}); w.servers(l, l) }}},
	},
	"fleet.shared-key": {
		hit: []example{{"two certificates", low_, func(w *world) {
			o := newHost("example.com")
			o.Chains = []Chain{chainOf(w.bundle, nil, now, nil, testpki.Make(&x509.Certificate{DNSNames: []string{"example.com"}, NotBefore: now, NotAfter: now.Add(80 * testpki.Day)}, inter, testpki.NewKey(testpki.RSA2048)), inter)}
			w.send(inter.LeafKey(testpki.RSA2048, []string{host}), inter)
			w.Hosts = append(w.Hosts, o)
		}}},
		miss: []example{{"one certificate on two hosts", 0, func(w *world) {
			l := inter.Leaf([]string{"*.example.com", "example.com"})
			w.send(l, inter)
			o := newHost("example.com")
			o.Chains = []Chain{chainOf(w.bundle, nil, now, nil, l, inter)}
			w.Hosts = append(w.Hosts, o)
		}}},
	},
}

func ids(list []scanner.Finding) []string {
	var out []string
	for _, f := range list {
		out = append(out, f.RuleID)
	}
	return out
}

func find(list []scanner.Finding, id string) *scanner.Finding {
	for i := range list {
		if list[i].RuleID == id {
			return &list[i]
		}
	}
	return nil
}

// A healthy server has no finding at all, not even an info.
func TestHealthy(t *testing.T) {
	if got := Run(healthy().Input); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestEveryRule(t *testing.T) {
	for _, r := range Catalog {
		ex := examples[r.ID]
		if len(ex.hit) == 0 || len(ex.miss) == 0 {
			t.Errorf("%s needs an example that it reports and one that it doesn't", r.ID)
		}
		for _, x := range ex.hit {
			w := healthy()
			x.make(w)
			got := Run(w.Input)
			f := find(got, r.ID)
			if f == nil {
				t.Errorf("%s, %s: not reported, only %v", r.ID, x.name, ids(got))
				continue
			}
			if f.Severity != x.sev {
				t.Errorf("%s, %s: %s, want %s (%s)", r.ID, x.name, f.Severity, x.sev, f.Evidence)
			}
			if f.Evidence == "" || strings.Contains(f.Evidence, "%!") || strings.Contains(f.Evidence, "0001") {
				t.Errorf("%s, %s: evidence %q", r.ID, x.name, f.Evidence)
			}
		}
		for _, x := range ex.miss {
			w := healthy()
			x.make(w)
			if f := find(Run(w.Input), r.ID); f != nil {
				t.Errorf("%s, %s: false alarm: %s", r.ID, x.name, f.Evidence)
			}
		}
	}
	for id := range examples {
		if _, ok := Lookup(id); !ok {
			t.Errorf("example for the unknown rule %s", id)
		}
	}
}

// One cause is one finding: these situations must not cascade.
func TestOneCauseOneFinding(t *testing.T) {
	for name, tc := range map[string]struct {
		make func(*world)
		want []string
	}{
		"expired":     {func(w *world) { w.leaf(testpki.Until(now.Add(-testpki.Day), 90)) }, []string{"cert.expired"}},
		"self-signed": {func(w *world) { w.send(testpki.SelfSigned([]string{host})) }, []string{"cert.self-signed"}},
		"own CA unknown": {func(w *world) {
			own := testpki.Root("Own CA", testpki.P256)
			w.send(own.Leaf([]string{host}, testpki.Valid(now.Add(-testpki.Day), 3650)))
		}, []string{"trust.untrusted"}},
		"SHA-1": {func(w *world) {
			old := testpki.Root("RSA Root", testpki.RSA2048)
			w.bundle = testpki.Bundle(old)
			w.send(old.Leaf([]string{host}, sha1))
		}, []string{"cert.weak-signature"}},
		"no TLS": {func(w *world) { w.noTLS() }, []string{"https.missing"}},
		"P-256 day": {func(w *world) {
			w.Now = p256Date
			w.send(p256CA.Leaf([]string{host}, testpki.Until(p256Date.Add(60*testpki.Day), 90)), p256CA)
		}, []string{"trust.p256-ca"}},
	} {
		w := healthy()
		tc.make(w)
		if got := ids(Run(w.Input)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// A broken cipher without forward secrecy has both faults. The second one is
// small print: the same change to the cipher list removes it.
func TestWeakCipherWithoutForwardSecrecy(t *testing.T) {
	const null, triple, dheNull = 0x003b, 0x000a, 0xc010 // RSA NULL, RSA 3DES, ECDHE NULL
	for name, tc := range map[string]struct {
		suites []uint16
		tls13  facts.State
		want   scanner.Severity
		same   bool // the evidence says that one change is enough
	}{
		"no encryption":                {[]uint16{gcm, null}, facts.Yes, low_, true},
		"3DES":                         {[]uint16{gcm, triple}, facts.Yes, low_, true},
		"nothing else on offer":        {[]uint16{rc4}, facts.No, low_, true},
		"next to a sound one":          {[]uint16{gcm, null, rsaGCM}, facts.Yes, low_, false},
		"broken but with ephemeral DH": {[]uint16{gcm, dheNull}, facts.Yes, 0, false},
	} {
		w := healthy()
		w.h.TLS.Suites[tlswire.TLS12] = tc.suites
		w.h.TLS.Versions[tlswire.TLS13] = tc.tls13
		f := find(Run(w.Input), "cipher.static-rsa")
		switch {
		case f == nil:
			if tc.want != 0 {
				t.Errorf("%s: not reported", name)
			}
		case f.Severity != tc.want || strings.Contains(f.Evidence, "fixes this as well") != tc.same:
			t.Errorf("%s: %s %q", name, f.Severity, f.Evidence)
		}
	}
}

// Renewing a certificate must not turn accepted findings into new ones.
func TestFingerprintSurvivesRenewal(t *testing.T) {
	fp := func(days int) string {
		w := healthy()
		w.send(p256CA.Leaf([]string{host}, testpki.Until(p256Date.Add(time.Duration(days)*testpki.Day), 90)), p256CA)
		return find(Run(w.Input), "trust.p256-ca").Fingerprint
	}
	if fp(1) != fp(5) {
		t.Error("another certificate changed the fingerprint")
	}
}

// A report in another language is about the same findings: a baseline written in
// one must hold in the other.
func TestFingerprintInAnotherLanguage(t *testing.T) {
	defer func() { _ = i18n.SetLang("en") }()
	of := func(lang string) (subjects []string, ids map[string]bool) {
		if err := i18n.SetLang(lang); err != nil {
			t.Fatal(err)
		}
		w := healthy()
		w.send(p256CA.Leaf([]string{host}, testpki.Until(p256Date.Add(testpki.Day), 90)), p256CA)
		w.h.Chains = append(w.h.Chains, w.h.Chains[0], healthy().h.Chains[0])
		ids = map[string]bool{}
		for _, f := range Run(w.Input) {
			subjects, ids[f.Fingerprint] = append(subjects, f.Subject), true
		}
		return subjects, ids
	}
	names, en := of("en")
	isimler, tr := of("tr")
	if len(en) == 0 || !maps.Equal(en, tr) {
		t.Errorf("English %v, Turkish %v", en, tr)
	}
	if n, i := strings.Join(names, ", "), strings.Join(isimler, ", "); !strings.Contains(n, " certificate") || !strings.Contains(i, " sertifikası") || strings.Contains(i, "certificate") {
		t.Errorf("English %q, Turkish %q", n, i)
	}
}

// Port 25 encrypts when it can; hard judgements would do harm there.
func TestMailServer(t *testing.T) {
	w := healthy()
	w.h.Target.Scheme, w.h.Target.Port, w.h.Web = "smtp", 25, nil
	w.leaf(testpki.Until(now.Add(-testpki.Day), 90))
	w.h.TLS.Versions[tlswire.SSL30] = facts.Yes
	got := Run(w.Input)
	if f := find(got, "cert.expired"); f == nil || f.Severity != medium_ {
		t.Errorf("%+v", f)
	}
	if f := find(got, "protocol.sslv3"); f == nil || f.Severity != low_ {
		t.Errorf("%+v", f)
	}
}

// A name that resolves only because of a wildcard record may not be used.
func TestWildcardDNS(t *testing.T) {
	w := healthy()
	w.h.Target.Origin, w.h.WildcardDNS = facts.FromCT, true
	w.send(inter.Leaf([]string{"example.org"}), inter)
	if f := find(Run(w.Input), "cert.name-mismatch"); f == nil || !f.NeedsReview() {
		t.Errorf("%+v", f)
	}
}

// CAA is missing once per registered domain, not once per host.
func TestCAAOncePerDomain(t *testing.T) {
	w := healthy()
	w.h.DNS.CAA = nil
	w.parent("max-age=31536000")
	w.Hosts[1].DNS.CAA = nil
	n := 0
	for _, f := range Run(w.Input) {
		if f.RuleID == "dns.no-caa" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d findings", n)
	}
}

func TestNewest(t *testing.T) {
	list := []facts.Issued{
		{Names: []string{"www.example.com"}, NotBefore: now.Add(-50 * testpki.Day)},
		{Names: []string{"*.example.com"}, NotBefore: now.Add(-5 * testpki.Day)},
		{Names: []string{"*.www.example.com", "other.example.com"}, NotBefore: now},
	}
	if got := Newest(list, host); got != &list[1] {
		t.Errorf("%+v", got)
	}
	if got := Newest(list, "example.com"); got != nil {
		t.Errorf("%+v", got)
	}
}

// A server with an RSA and an ECDSA certificate: a finding says which one it
// means, and both can have the same finding.
func TestTwoCertificates(t *testing.T) {
	w := healthy()
	late := testpki.Until(now.Add(-testpki.Day), 90)
	a, b := *w.send(inter.LeafKey(testpki.RSA2048, []string{host}, late), inter), *w.send(inter.Leaf([]string{host}, late), inter)
	w.h.Chains = []Chain{a, b}
	var got []string
	for _, f := range Run(w.Input) {
		got = append(got, f.RuleID+" "+f.Subject)
	}
	if !slices.Equal(got, []string{"cert.expired RSA certificate", "cert.expired ECDSA certificate"}) {
		t.Errorf("%q", got)
	}
}

// "localhost" is 127.0.0.1 and ::1; most test servers listen on one of them.
func TestLoopbackAddressDown(t *testing.T) {
	w := healthy()
	w.h.Servers = []facts.Server{{Addr: netip.MustParseAddr("127.0.0.1"), Chain: w.h.Chains[0].Chain}, {Addr: netip.MustParseAddr("::1"), Err: "refused"}}
	if got := Run(w.Input); len(got) > 0 {
		t.Errorf("%+v", got)
	}
	w.h.Servers[1].Addr = netip.MustParseAddr("2001:db8::1")
	if got := Run(w.Input); len(got) != 1 {
		t.Errorf("%+v", got)
	}
}

// ffdhe2048 is the prime of the group of that name (RFC 7919, A.1).
const ffdhe2048 = "" +
	"FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617A" +
	"D3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797A" +
	"BC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61" +
	"9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B423861285C97FFFFFFFFFFFFFFFF"

// rfc5114 is the prime of the 2048-bit group with a 256-bit subgroup (RFC 5114, 2.3).
const rfc5114 = "" +
	"87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00E00DF8F1D61957D4FAF7DF4561B2AA3016C3D91134096FAA3BF4296D830E9A7C" +
	"209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76" +
	"B63ACAE1CAA6B7902D52526735488A0EF13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026" +
	"C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103A4B54330C198AF126116D2276E11715F693877FAD7EF09CADB094AE91E1A1597"
