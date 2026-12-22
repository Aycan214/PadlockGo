package rules

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/testpki"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

const first, second, third = "192.0.2.1", "192.0.2.2", "192.0.2.3"

// also puts one more healthy server behind the name, with this chain.
func (w *world) also(certs ...*testpki.Pair) *Host {
	addr := func(n int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(n)}) }
	if len(w.h.Servers) == 0 {
		w.h.Servers = []facts.Server{{Addr: addr(1), Chain: w.h.Chains[0].Chain}}
	}
	o := newHost(host)
	o.DNS, o.TLS.Partial = nil, true
	o.Web = &facts.Web{Secure: []facts.Hop{w.h.Web.Secure[0]}}
	o.Chains = []Chain{chainOf(w.bundle, w.private, w.Now, w.fetched, certs...)}
	o.TLS.Chains = []facts.Chain{o.Chains[0].Chain}
	o.Servers = []facts.Server{{Addr: addr(len(w.h.Servers) + 1), Chain: o.Chains[0].Chain}}
	w.h.Servers = append(w.h.Servers, o.Servers[0])
	w.h.Others = append(w.h.Others, o)
	return o
}

func where(list []scanner.Finding) []string {
	var out []string
	for _, f := range list {
		out = append(out, strings.TrimSpace(f.RuleID+" "+f.Subject))
	}
	return out
}

// badChains are servers with one fault in the certificate or the chain each.
func badChains() map[string][]*testpki.Pair {
	own := testpki.Root("Own CA", testpki.P384)
	old := root.CA("Expired CA", testpki.P384, testpki.Until(now.Add(-testpki.Day), 365))
	return map[string][]*testpki.Pair{
		"cert.self-signed":           {testpki.SelfSigned([]string{host})},
		"trust.untrusted":            {own.Leaf([]string{host})},
		"trust.incomplete-chain":     {inter.Leaf([]string{host})},
		"trust.expired-intermediate": {old.Leaf([]string{host}), old},
		"cert.expired":               {inter.Leaf([]string{host}, testpki.Until(now.Add(-testpki.Day), 90)), inter},
		"cert.not-yet-valid":         {inter.Leaf([]string{host}, testpki.Valid(now.Add(testpki.Day), 90)), inter},
		"cert.name-mismatch":         {inter.Leaf([]string{"other.example"}), inter},
		"cert.weak-key":              {inter.LeafKey(testpki.RSA1024, []string{host}), inter},
	}
}

// Visitors get any of the addresses, so each one has to pass the rules for
// certificates by itself.
func TestCertificateOfEveryAddress(t *testing.T) {
	good := inter.Leaf([]string{host})
	for id, bad := range badChains() {
		for _, tc := range []struct {
			name string
			make func(*world)
			want string
		}{
			{"second address", func(w *world) { w.also(bad...) }, id + " " + second},
			{"first address", func(w *world) { w.send(bad...); w.also(good, inter) }, id + " " + first},
			{"both the same", func(w *world) { w.send(bad...); w.also(bad...) }, id},
			{"two of three", func(w *world) { w.also(bad...); w.also(bad...) }, id + " " + second + ", " + third},
			{"same certificate, good chain first", func(w *world) {
				if id == "trust.incomplete-chain" {
					w.send(bad[0], inter)
				}
				w.also(bad...)
			}, id + " " + second},
		} {
			w := healthy()
			if id == "trust.incomplete-chain" {
				w.fetched = []*testpki.Pair{inter}
			}
			tc.make(w)
			got := Run(w.Input)
			if !slices.Equal(where(got), []string{tc.want}) {
				t.Errorf("%s, %s: %q, want %q", id, tc.name, where(got), tc.want)
				continue
			}
			f := got[0]
			named := strings.Contains(f.Evidence, "192.0.2.")
			if named != (tc.name != "both the same") {
				t.Errorf("%s, %s: evidence %q", id, tc.name, f.Evidence)
			}
			// Some visitors have trouble, not all; and the good certificate
			// is already there.
			if named && (f.Severity != high_ || !strings.Contains(f.Remediation, "other addresses")) {
				t.Errorf("%s, %s: %s, %q", id, tc.name, f.Severity, f.Remediation)
			}
		}
	}
}

// Two addresses can have two different faults, and the same fault with two
// certificates is two things to repair.
func TestFaultsOfTwoAddresses(t *testing.T) {
	bad := badChains()
	w := healthy()
	w.send(bad["cert.expired"]...)
	w.also(bad["cert.self-signed"]...)
	got := Run(w.Input)
	if !slices.Equal(where(got), []string{"cert.expired " + first, "cert.self-signed " + second}) {
		t.Errorf("%q", where(got))
	}
	if got[0].Severity != critical_ || strings.Contains(got[0].Remediation, "other addresses") {
		t.Errorf("nothing works here: %s, %q", got[0].Severity, got[0].Remediation)
	}

	w = healthy()
	w.send(bad["cert.expired"]...)
	w.also(inter.Leaf([]string{host}, testpki.Until(now.Add(-9*testpki.Day), 90)), inter)
	if got := where(Run(w.Input)); !slices.Equal(got, []string{"cert.expired " + first, "cert.expired " + second}) {
		t.Errorf("%q", got)
	}
}

// The first address shows both its certificates, a further one often only the
// one for current clients.
func TestTwoCertificatesAndAddresses(t *testing.T) {
	expired := testpki.Until(now.Add(-testpki.Day), 90)
	good, bad := inter.Leaf([]string{host}), inter.Leaf([]string{host}, expired)
	rsa := inter.LeafKey(testpki.RSA2048, []string{host})
	oldRSA := inter.LeafKey(testpki.RSA2048, []string{host}, expired)
	for name, tc := range map[string]struct {
		ecdsa, rsa, other, otherRSA *testpki.Pair
		want                        string
	}{
		"RSA certificate, nobody asked the other one": {good, oldRSA, good, nil, "cert.expired RSA certificate"},
		"RSA certificate, the other one is fine":      {good, oldRSA, good, rsa, "cert.expired " + first + ", RSA certificate"},
		"RSA certificate at the other one":            {good, rsa, good, oldRSA, "cert.expired " + second + ", RSA certificate"},
		"the first certificate, everywhere":           {bad, rsa, bad, nil, "cert.expired ECDSA certificate"},
		"the first certificate, only here":            {bad, rsa, good, nil, "cert.expired " + first + ", ECDSA certificate"},
	} {
		w := healthy()
		more := func(h *Host, p *testpki.Pair) {
			if p != nil {
				h.Chains = append(h.Chains, chainOf(w.bundle, w.private, w.Now, w.fetched, p, inter))
			}
		}
		w.send(tc.ecdsa, inter)
		more(w.also(tc.other, inter), tc.otherRSA)
		more(w.h, tc.rsa)
		if got := where(Run(w.Input)); !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// A remark that is true of every address is made once, whatever the details.
func TestRemarksAreNotRepeated(t *testing.T) {
	w := healthy()
	w.send(inter.Leaf([]string{host}, testpki.Valid(now.Add(-testpki.Day), 199)), inter)
	w.also(inter.Leaf([]string{host}, testpki.Valid(now.Add(-2*testpki.Day), 198)), inter)
	if got := where(Run(w.Input)); !slices.Equal(got, []string{"renewal.lifetime-shrinks"}) {
		t.Errorf("%q", got)
	}
}

// Whoever has only IPv4 gets the bad server and nothing else.
func TestOnlyIPv6Works(t *testing.T) {
	w := healthy()
	w.send(badChains()["cert.expired"]...)
	o := w.also(inter.Leaf([]string{host}), inter)
	o.Servers[0].Addr = netip.MustParseAddr("2001:db8::1")
	if got := Run(w.Input); len(got) != 1 || got[0].Severity != critical_ || got[0].Subject != first {
		t.Errorf("%+v", got)
	}
}

// What a further address accepts, and what its page says, counts too.
func TestSettingsOfEveryAddress(t *testing.T) {
	old := func(h *Host) { h.TLS.Versions[tlswire.TLS11] = facts.Yes }
	for name, tc := range map[string]struct {
		change func(*Host)
		id     string
		more   bool // the first address shows more than the others could
	}{
		"old version":       {old, "protocol.legacy-tls", false},
		"SSL 3.0":           {func(h *Host) { h.TLS.Versions[tlswire.SSL30] = facts.Yes }, "protocol.sslv3", false},
		"no TLS 1.3":        {func(h *Host) { h.TLS.Versions[tlswire.TLS13] = facts.No; delete(h.TLS.Suites, tlswire.TLS13) }, "protocol.no-tls13", false},
		"broken cipher":     {func(h *Host) { h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, 0xc011} }, "cipher.broken", false},
		"static RSA":        {func(h *Host) { h.TLS.Suites[tlswire.TLS12] = []uint16{gcm, rsaGCM} }, "cipher.static-rsa", false},
		"short DH":          {func(h *Host) { h.TLS.DHBits = 1024 }, "cipher.weak-dh", false},
		"no HSTS":           {func(h *Host) { h.Web.Secure[0].HSTS = nil }, "https.hsts-missing", false},
		"back to plain web": {func(h *Host) { h.Web.Secure[0].Location = "http://" + host + "/" }, "https.insecure-hop", true},
	} {
		good := []*testpki.Pair{inter.Leaf([]string{host}), inter}
		w := healthy()
		tc.change(w.also(good...))
		if got := where(Run(w.Input)); !slices.Equal(got, []string{tc.id + " " + second}) {
			t.Errorf("%s at the second address: %q", name, got)
		}
		w = healthy()
		w.also(good...)
		tc.change(w.h)
		want := tc.id + " " + first
		if tc.more {
			want = tc.id
		}
		if got := where(Run(w.Input)); !slices.Equal(got, []string{want}) {
			t.Errorf("%s at the first address: %q", name, got)
		}
		w = healthy()
		tc.change(w.also(good...))
		tc.change(w.h)
		if got := where(Run(w.Input)); !slices.Equal(got, []string{tc.id}) {
			t.Errorf("%s at both: %q", name, got)
		}
		// Without an answer from the other address nothing is said about it.
		w = healthy()
		w.also(good...).Gaps = []facts.Gap{{What: "TLS 1.1", Reason: "no answer"}}
		tc.change(w.h)
		if strings.HasPrefix(tc.id, "https.") {
			w.h.Others[0].Web.Secure[0].Err = "no HTTP answer in time"
		}
		if got := where(Run(w.Input)); !slices.Equal(got, []string{tc.id}) {
			t.Errorf("%s, the other one unknown: %q", name, got)
		}
	}
}

// Only the date tells the servers apart: one was missed when the certificate
// was renewed, and that is one finding.
func TestServerMissedByRenewal(t *testing.T) {
	soon := []*testpki.Pair{inter.Leaf([]string{host}, testpki.Until(now.Add(5*testpki.Day), 90)), inter}
	fresh := []*testpki.Pair{inter.Leaf([]string{host}), inter}
	for addr, chains := range map[string][2][]*testpki.Pair{first: {soon, fresh}, second: {fresh, soon}} {
		w := healthy()
		w.send(chains[0]...)
		w.also(chains[1]...)
		got := Run(w.Input)
		if !slices.Equal(where(got), []string{"fleet.inconsistent " + addr}) || got[0].Severity != high_ {
			t.Errorf("%s: %+v", addr, got)
		}
	}
}

// A few questions show what a server accepts, never what it lacks.
func TestFewQuestionsProveNoLack(t *testing.T) {
	w := healthy()
	o := w.also(inter.Leaf([]string{host}), inter)
	o.TLS.Versions[tlswire.TLS13] = facts.No
	o.TLS.Suites = map[uint16][]uint16{tlswire.TLS12: {0xc027}} // no browser has this one
	o.TLS.Groups, o.TLS.PostQuantum = nil, facts.NotAsked
	if got := where(Run(w.Input)); !slices.Equal(got, []string{"protocol.no-tls13 " + second}) {
		t.Errorf("%q", got)
	}
}

// Accepting a finding on one address must not hide it on another one, and a
// second address must not make an accepted finding new.
func TestFingerprintsOfAddresses(t *testing.T) {
	bad := badChains()["cert.self-signed"]
	alone := healthy()
	alone.send(bad...)
	a := Run(alone.Input)[0]
	w := healthy()
	w.send(bad...)
	w.also(inter.Leaf([]string{host}), inter)
	b := Run(w.Input)[0]
	w = healthy()
	w.also(bad...)
	c := Run(w.Input)[0]
	if a.Fingerprint != b.Fingerprint || a.Fingerprint == c.Fingerprint {
		t.Errorf("alone %s, first %s, second %s", a.Fingerprint, b.Fingerprint, c.Fingerprint)
	}
}
