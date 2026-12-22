package data

import (
	"crypto/ecdsa"
	"crypto/x509"
	"slices"
	"testing"
	"time"
)

func TestEmbeddedBundle(t *testing.T) {
	b, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	per := map[Store]int{}
	var p256 []string
	for _, r := range b.Roots {
		for s, e := range r.Stores {
			per[s]++
			if !e.IssuedUntil.IsZero() && (e.IssuedUntil.Year() < 2020 || e.IssuedUntil.Year() > 2035) {
				t.Errorf("%s in %s: %s", r.Name, s, e.IssuedUntil)
			}
		}
		if k, ok := r.Cert.PublicKey.(*ecdsa.PublicKey); ok && k.Curve.Params().BitSize == 256 {
			p256 = append(p256, r.Name)
		}
	}
	t.Logf("roots per store: %v; P-256 roots: %v; %d logs, %d CAs", per, p256, len(b.Logs), len(b.CAA))
	if !slices.Contains(p256, "Amazon Root CA 3") {
		t.Error("Amazon Root CA 3 is a P-256 root and should be known")
	}
	for _, r := range b.Roots {
		if r.Name == "ISRG Root X1" && len(r.Stores) != 4 {
			t.Errorf("ISRG Root X1 is in %d stores", len(r.Stores))
		}
		if r.Name == "Izenpe.com" {
			if got := r.Stores[Mozilla].IssuedUntil; !got.Equal(time.Date(2026, 4, 15, 23, 59, 59, 0, time.UTC)) {
				t.Errorf("Izenpe in Mozilla: %s", got)
			}
		}
	}
}

// The pool behind PadlockGo's own requests on machines without a store.
func TestPool(t *testing.T) {
	b, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	p, n := b.Pool(Mozilla), 0
	for _, r := range b.Roots {
		e, trusted := r.Stores[Mozilla]
		_, err := r.Cert.Verify(x509.VerifyOptions{Roots: p, CurrentTime: b.BuiltAt, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if want := trusted && e.IssuedUntil.IsZero() && len(e.Names) == 0; want != (err == nil) {
			t.Errorf("%s: in the pool %v, want %v (%v)", r.Name, err == nil, want, err)
		} else if want {
			n++
		}
	}
	if n < 80 {
		t.Errorf("only %d roots", n)
	}
}

func TestEvents(t *testing.T) {
	for _, e := range Events() {
		if e.ID == "" || e.Rule == "" || e.Date.IsZero() || len(e.Stores) == 0 || len(e.Sources) == 0 || len(e.Clients) == 0 {
			t.Errorf("incomplete event: %+v", e)
		}
		for _, s := range e.Stores {
			if !slices.Contains(Stores, s) {
				t.Errorf("%s: unknown store %q", e.ID, s)
			}
		}
	}
	if len(Events()) == 0 {
		t.Error("no events")
	}
}

// A download that lost most of its content must not replace good data.
func TestIncompleteBundleIsRefused(t *testing.T) {
	b, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	b.Roots = b.Roots[:20]
	if _, err := b.Encode(); err == nil {
		t.Error("a bundle with 20 roots was accepted")
	}
}
