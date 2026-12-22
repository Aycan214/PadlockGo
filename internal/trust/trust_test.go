package trust

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/Aycan214/certgate/internal/data"
	"github.com/Aycan214/certgate/internal/testpki"
)

var now = testpki.Now

func certs(list ...*testpki.Pair) []*x509.Certificate {
	var out []*x509.Certificate
	for _, p := range list {
		out = append(out, p.Cert)
	}
	return out
}

func TestEvaluate(t *testing.T) {
	root := testpki.Root("Root", testpki.P384)
	ca := root.CA("CA", testpki.P384)
	leaf := ca.Leaf([]string{"example.com"})
	e := New(testpki.Bundle(root), nil, data.Events())

	r := e.Evaluate(leaf.Cert, certs(ca), now, now)
	if r.TrustedBy() != 4 || !r.Known() || r.Private || len(r.Best()) != 3 {
		t.Errorf("%+v", r)
	}
	r = e.Evaluate(leaf.Cert, nil, now, now)
	if r.Known() || r.Verdicts[0].Why != Unknown || r.Best() != nil {
		t.Errorf("without the intermediate: %+v", r)
	}
	if m := e.Missing(leaf.Cert, nil); m != leaf.Cert {
		t.Errorf("missing above %v", m)
	}
	if m := e.Missing(leaf.Cert, certs(ca)); m != nil {
		t.Errorf("nothing is missing, got %v", m.Subject)
	}
	// An expired certificate is not also untrusted.
	old := ca.Leaf([]string{"example.com"}, testpki.Until(now.Add(-testpki.Day), 90))
	if r := e.Evaluate(old.Cert, certs(ca), now, now); r.TrustedBy() != 4 {
		t.Errorf("expired: %+v", r)
	}
	// Someone else's CA of the same name does not count.
	fake := testpki.Root("Root", testpki.P384).CA("CA", testpki.P384)
	if r := e.Evaluate(fake.Leaf([]string{"example.com"}).Cert, certs(fake), now, now); r.Known() {
		t.Error("a CA with a known name but another key was trusted")
	}
	// A certificate that may not sign others must not become a CA.
	below := leaf.Leaf([]string{"example.com"})
	if r := e.Evaluate(below.Cert, certs(leaf, ca), now, now); r.Known() {
		t.Error("a server certificate was accepted as a CA")
	}
}

func TestPrivateCA(t *testing.T) {
	own := testpki.Root("Own", testpki.P256)
	leaf := own.Leaf([]string{"intranet"})
	r := New(testpki.Bundle(), certs(own), nil).Evaluate(leaf.Cert, nil, now, now)
	if !r.Private || r.Known() || len(r.Best()) != 2 {
		t.Errorf("%+v", r)
	}
}

// The day of the change begins at 00:00 UTC on 15 March 2027.
func TestP256Day(t *testing.T) {
	day := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	root := testpki.Root("Root", testpki.P384)
	ca := root.CA("CA", testpki.P256)
	leaf := ca.Leaf([]string{"example.com"}, testpki.Until(day.Add(30*testpki.Day), 90))
	e := New(testpki.Bundle(root), nil, data.Events())
	for at, trusted := range map[time.Time]int{day.Add(-time.Second): 4, day: 0} {
		r := e.Evaluate(leaf.Cert, certs(ca), at, leaf.Cert.NotBefore)
		if r.TrustedBy() != trusted {
			t.Errorf("%s: trusted by %d, want %d", at, r.TrustedBy(), trusted)
		}
		if h := r.Verdicts[0].Hits; len(h) != 1 || !h[0].Event.Date.Equal(day) || !h[0].Issuing || h[0].CA != ca.Cert && !h[0].CA.Equal(ca.Cert) {
			t.Errorf("%s: %+v", at, h)
		}
	}
	// A P-256 root goes from Windows three weeks earlier.
	root = testpki.Root("Root", testpki.P256)
	leaf = root.Leaf([]string{"example.com"}, testpki.Until(day.Add(30*testpki.Day), 90))
	r := New(testpki.Bundle(root), nil, data.Events()).Evaluate(leaf.Cert, nil, day.Add(-testpki.Day), leaf.Cert.NotBefore)
	if r.TrustedBy() != 3 || r.Verdicts[3].Why != PastEvent {
		t.Errorf("%+v", r)
	}
}

func TestStoreLimits(t *testing.T) {
	root := testpki.Root("Root", testpki.P384)
	b := testpki.Bundle(root)
	last := now.Add(-testpki.Day)
	b.Roots[0].Stores[data.Chrome] = data.Entry{IssuedUntil: last}
	b.Roots[0].Stores[data.Apple] = data.Entry{Names: []string{"*.tr"}}
	delete(b.Roots[0].Stores, data.Microsoft)
	e := New(b, nil, nil)
	for _, tc := range []struct {
		name   string
		issued time.Time
		want   [4]Why // Chrome, Mozilla, Apple, Microsoft
	}{
		{"www.example.com", last, [4]Why{"", "", NameLimited, Unknown}},
		{"www.example.com", last.Add(time.Second), [4]Why{IssuedTooLate, "", NameLimited, Unknown}},
		{"www.example.com.tr", last, [4]Why{"", "", "", Unknown}},
	} {
		r := e.Evaluate(root.Leaf([]string{tc.name}).Cert, nil, now, tc.issued)
		for i, v := range r.Verdicts {
			if v.Why != tc.want[i] || v.Trusted != (tc.want[i] == "") {
				t.Errorf("%s issued %s, %s: %q, want %q", tc.name, tc.issued, v.Store, v.Why, tc.want[i])
			}
		}
	}
}

func TestSelfSigned(t *testing.T) {
	root := testpki.Root("Root", testpki.P384)
	if !SelfSigned(root.Cert) || !SelfSigned(testpki.SelfSigned([]string{"a.example"}).Cert) {
		t.Error("not recognized")
	}
	if SelfSigned(root.Leaf([]string{"a.example"}).Cert) {
		t.Error("false alarm")
	}
}
