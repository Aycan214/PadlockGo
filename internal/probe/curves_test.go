package probe

import (
	"crypto/tls"
	"net"
	"slices"
	"testing"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/testpki"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

// A server without TLS 1.3 names only its favorite curve. Whether it takes
// P-256, the one that every program knows, must come out without one more
// connection.
func TestCurvesOfOldServer(t *testing.T) {
	look := func(curves ...tls.CurveID) (*facts.TLS, int) {
		t.Helper()
		cfg := config(host)
		cfg.MaxVersion, cfg.CurvePreferences = tls.VersionTLS12, curves
		_, port := website(t, cfg, nil, nil)
		e := prober().Endpoint(t.Context(), target(port))
		if e.TLS == nil || len(e.Gaps) > 0 {
			t.Fatalf("status %s (%s), gaps %+v", e.Status, e.Reason, e.Gaps)
		}
		return e.TLS, e.Connections
	}
	usual, before := look(tls.CurveP256)
	if !slices.Equal(usual.Curves12, []uint16{0x0017}) || len(usual.Refused12) > 0 {
		t.Errorf("P-256 only: curves %x, refused %x", usual.Curves12, usual.Refused12)
	}

	both, n := look(tls.X25519, tls.CurveP256)
	if !slices.Contains(both.Curves12, 0x001d) || !slices.Contains(both.Curves12, 0x0017) {
		t.Errorf("X25519 and P-256: curves %x", both.Curves12)
	}
	if n > before {
		t.Errorf("%d connections, %d before", n, before)
	}

	other, n := look(tls.X25519, tls.CurveP384)
	if !slices.Contains(other.Curves12, 0x0018) || len(other.Refused12) > 0 {
		t.Errorf("X25519 and P-384: curves %x, refused %x", other.Curves12, other.Refused12)
	}
	if n > before {
		t.Errorf("%d connections, %d before", n, before)
	}

	one, n := look(tls.X25519)
	if !slices.Equal(one.Curves12, []uint16{0x001d}) || !slices.Contains(one.Refused12, 0x0017) || !slices.Contains(one.Refused12, 0x0018) || slices.Contains(one.Refused12, 0x001d) {
		t.Errorf("X25519 only: curves %x, refused %x", one.Curves12, one.Refused12)
	}
	if n > before {
		t.Errorf("%d connections, %d before", n, before)
	}
	sort := func(l []uint16) []uint16 { l = slices.Clone(l); slices.Sort(l); return l }
	for name, got := range map[string]*facts.TLS{"both": both, "one": one} {
		if got.Versions[tlswire.TLS12] != facts.Yes || !slices.Equal(sort(got.Suites[tlswire.TLS12]), sort(usual.Suites[tlswire.TLS12])) {
			t.Errorf("%s: TLS 1.2 %v, ciphers %x, want %x", name, got.Versions[tlswire.TLS12], got.Suites[tlswire.TLS12], usual.Suites[tlswire.TLS12])
		}
		if got.SecureReneg != usual.SecureReneg || got.Compression != usual.Compression {
			t.Errorf("%s: renegotiation %v, compression %v", name, got.SecureReneg, got.Compression)
		}
	}
}

// Many servers follow the order of the client. That one picks RSA because it
// came first must not look like a refusal of P-256.
func TestCurvesOfServerThatFollowsTheClient(t *testing.T) {
	mine := []uint16{0xc013, 0x002f}
	got := following(t, mine, tls.X25519, tls.CurveP256)
	if len(got.Refused12) > 0 || !slices.Contains(got.Curves12, 0x0017) || len(got.Suites[tlswire.TLS12]) != len(mine) {
		t.Errorf("%+v", got)
	}
}

// Without P-256 such a server picks a cipher that needs no curve. That is
// neither its favorite nor a sign of an order of its own.
func TestOrderOfServerWithoutP256(t *testing.T) {
	got := following(t, []uint16{0xc013, 0x002f}, tls.X25519)
	if got.OwnOrder == facts.Yes || len(got.Refused12) == 0 || !slices.Equal(got.Suites[tlswire.TLS12], []uint16{0xc013, 0x002f}) {
		t.Errorf("own order %v, refused %x, ciphers %x", got.OwnOrder, got.Refused12, got.Suites[tlswire.TLS12])
	}
}

// following looks at a server with TLS 1.2 that takes the first of its
// ciphers on the list of the client.
func following(t *testing.T, mine []uint16, curves ...tls.CurveID) *facts.TLS {
	t.Helper()
	leaf := ca.LeafKey(testpki.RSA2048, []string{host})
	cfg := &tls.Config{MaxVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Cert.Raw, ca.Cert.Raw}, PrivateKey: leaf.Key}}}
	cfg.CipherSuites, cfg.CurvePreferences = mine, curves
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		one := cfg.Clone()
		one.GetConfigForClient = nil
		for _, id := range h.CipherSuites {
			if tlswire.Lookup(id).Kx == "ECDHE" && !slices.ContainsFunc(h.SupportedCurves, func(c tls.CurveID) bool { return slices.Contains(curves, c) }) {
				continue
			}
			if slices.Contains(mine, id) {
				one.CipherSuites = []uint16{id}
				break
			}
		}
		return one, nil
	}
	_, port := website(t, cfg, nil, nil)
	e := prober().Endpoint(t.Context(), target(port))
	if e.TLS == nil {
		t.Fatalf("status %s (%s)", e.Status, e.Reason)
	}
	return e.TLS
}

// SSL 3.0 can't carry the name of the site, so its answer may come from
// another one. It must not shorten the list of this one.
func TestSSL3SaysNothingAboutTheList(t *testing.T) {
	port := byVersion(t, func(v uint16, _ bool, c net.Conn) bool {
		if v != tlswire.SSL30 {
			return false
		}
		hello := append(append([]byte{2, 0, 0, 38, 3, 0}, make([]byte, 32)...), 0, 0xc0, 0x09, 0)
		c.Write(append(append([]byte{22, 3, 0, 0, byte(len(hello) + 4)}, hello...), 14, 0, 0, 0))
		c.Close()
		return true
	})
	e := prober().Endpoint(t.Context(), target(port))
	if e.TLS == nil || !slices.Equal(e.TLS.Suites[tlswire.SSL30], []uint16{0xc009}) {
		t.Fatalf("%s %+v", e.Reason, e.TLS)
	}
	if !slices.Contains(e.TLS.Suites[tlswire.TLS12], 0xc009) {
		t.Errorf("TLS 1.2: %x", e.TLS.Suites[tlswire.TLS12])
	}
}
