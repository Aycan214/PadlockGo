package clients

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

func rsaLeaf(bits uint) facts.Chain {
	n := new(big.Int).Lsh(big.NewInt(1), bits-1)
	return facts.Chain{Certs: []*x509.Certificate{{PublicKey: &rsa.PublicKey{N: n, E: 65537}}}}
}

func ecLeaf(c elliptic.Curve) facts.Chain {
	return facts.Chain{Certs: []*x509.Certificate{{PublicKey: &ecdsa.PublicKey{Curve: c}}}}
}

// server builds the facts of a server that speaks exactly these versions.
func server(leaf facts.Chain, versions ...uint16) *facts.TLS {
	t := &facts.TLS{Versions: map[uint16]facts.State{}, Suites: map[uint16][]uint16{}, Chains: []facts.Chain{leaf}}
	for v := uint16(tlswire.SSL30); v <= tlswire.TLS13; v++ {
		t.Versions[v] = facts.No
		if slices.Contains(versions, v) {
			t.Versions[v] = facts.Yes
		}
	}
	return t
}

// outcome maps every client to yes, no or unknown.
func outcome(t *facts.TLS, complete bool) map[string]Result {
	out := map[string]Result{}
	for _, r := range Check(t, true, complete) {
		out[r.Name] = r
	}
	return out
}

func expect(t *testing.T, got map[string]Result, want facts.State, names ...string) {
	t.Helper()
	for _, n := range names {
		r, ok := got[n]
		if !ok {
			t.Errorf("%s is not in the table", n)
		} else if r.State != want {
			t.Errorf("%s: %v (%s), want %v", n, r.State, r.Reason, want)
		}
	}
}

const (
	safari = "iOS 13+ / Safari"
	deb11  = "curl / OpenSSL 1.1.1 (Debian 11)"
	deb12  = "curl / OpenSSL 3.0 (Debian 12)"
	deb13  = "curl / OpenSSL 3.5 (Debian 13)"
	el7    = "OpenSSL 1.0.2 (CentOS 7)"
	java8o = "Java 8 (2018)"
	java11 = "Java 11"
)

func TestModernServerLeavesOnlyOldClientsOut(t *testing.T) {
	s := server(rsaLeaf(2048), tlswire.TLS12, tlswire.TLS13)
	s.Suites[tlswire.TLS13] = []uint16{0x1301, 0x1302, 0x1303}
	s.Suites[tlswire.TLS12] = []uint16{0xc02f, 0xc030, 0xcca8}
	s.Groups = []uint16{0x11ec, 0x001d, 0x0017, 0x0018}
	got := outcome(s, true)
	expect(t, got, facts.No, "Android 4.4", "Windows 7", "Windows 8.1")
	expect(t, got, facts.Yes, "Android 5–6", "Android 7.0", "Android 8", "Android 10–16", safari, "Chrome 159", "Edge 159", "Firefox 162",
		java8o, "Java 8", java11, el7, deb11, deb12, deb13, "Go 1.27", "Windows 10", "Windows 11")
	if r := got["Windows 7"]; !strings.Contains(r.Reason, "TLS 1.0") {
		t.Errorf("the reason does not name the version: %q", r.Reason)
	}
	if r := got["Windows 8.1"]; !strings.Contains(r.Reason, "cipher") {
		t.Errorf("the reason does not name the ciphers: %q", r.Reason)
	}
	if got["Android 7.0"].Version != tlswire.TLS12 || got["Chrome 159"].Version != tlswire.TLS13 {
		t.Errorf("versions: %v, %v", got["Android 7.0"], got["Chrome 159"])
	}
}

func TestOldServerLeavesNewClientsOut(t *testing.T) {
	s := server(rsaLeaf(2048), tlswire.TLS10)
	s.Suites[tlswire.TLS10] = []uint16{0x0035, 0x002f, 0x000a}
	got := outcome(s, true)
	expect(t, got, facts.No, "Chrome 159", "Firefox 162", "Edge 159", "Go 1.27", "Java 8", java11, deb11, deb13)
	expect(t, got, facts.Yes, "Android 4.4", "Windows 7", "Windows 11", java8o, el7, deb12)
	expect(t, got, facts.Unknown, safari) // Apple does not say when the old versions go
}

// OpenSSL 3 still offers TLS 1.0, but not the SHA-1 signature it needs there.
func TestSignedKeyExchangeOfOldVersions(t *testing.T) {
	s := server(rsaLeaf(2048), tlswire.TLS10)
	s.Suites[tlswire.TLS10], s.Curves12 = []uint16{0xc014, 0xc013}, []uint16{0x0017}
	got := outcome(s, true)
	expect(t, got, facts.No, deb12)
	expect(t, got, facts.Yes, el7, "Windows 7")
	// With RSA on the list too, the server's choice decides.
	s.Suites[tlswire.TLS10] = []uint16{0xc014, 0x002f}
	expect(t, outcome(s, true), facts.No, deb12)
	s.Suites[tlswire.TLS10], s.OwnOrder = []uint16{0x002f, 0xc014}, facts.Yes
	expect(t, outcome(s, true), facts.Yes, deb12)
}

func TestStaticRSAOnly(t *testing.T) {
	s := server(rsaLeaf(2048), tlswire.TLS12)
	s.Suites[tlswire.TLS12] = []uint16{0x009d, 0x009c, 0x0035, 0x002f}
	got := outcome(s, true)
	expect(t, got, facts.No, "Go 1.27", java11, "Android 4.4")
	expect(t, got, facts.Yes, "Chrome 159", "Java 8", deb13, "Windows 8.1")
	expect(t, got, facts.Unknown, safari)
}

func TestCurvesDecide(t *testing.T) {
	s := server(rsaLeaf(2048), tlswire.TLS12)
	s.Suites[tlswire.TLS12], s.Curves12 = []uint16{0xc02f, 0xc013}, []uint16{0x001d}
	got := outcome(s, true)
	expect(t, got, facts.Yes, "Chrome 159", "Android 8")
	expect(t, got, facts.Unknown, "Android 7.0", java8o) // nobody asked for P-256
	s.Refused12 = []uint16{0x0017}
	got = outcome(s, true)
	expect(t, got, facts.No, "Android 7.0")
	expect(t, got, facts.Unknown, java8o) // P-384 is still open
	// The groups with numbers from 0x0100 on belong to TLS 1.3 alone.
	s.Refused12 = tlswire.Groups12()
	s.Curves12 = []uint16{0x001a}
	expect(t, outcome(s, true), facts.No, "Android 7.0", java8o, "Java 8", java11, deb13, "Chrome 159", "Go 1.27")
	s.Curves12 = []uint16{0x001d, 0x0017}
	expect(t, outcome(s, true), facts.Yes, "Android 7.0", java8o)
}

func TestKeyTypes(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	s := server(facts.Chain{Certs: []*x509.Certificate{{PublicKey: key.Public()}}}, tlswire.TLS13)
	s.Suites[tlswire.TLS13], s.Groups = []uint16{0x1301}, []uint16{0x001d, 0x0017}
	got := outcome(s, true)
	expect(t, got, facts.No, "Chrome 159", "Firefox 162", "Windows 11")
	expect(t, got, facts.Yes, deb12, "Go 1.27")
	expect(t, got, facts.No, java11)
	if r := got["Chrome 159"]; !strings.Contains(r.Reason, "Ed25519") {
		t.Errorf("the reason does not name the key: %q", r.Reason)
	}

	// TLS 1.2 is no way out: both know 1.3, so they settle on that.
	s.Versions[tlswire.TLS12] = facts.Yes
	s.Suites[tlswire.TLS12] = []uint16{0xc02b}
	expect(t, outcome(s, true), facts.No, "Chrome 159", "Android 7.0")
	s.Versions[tlswire.TLS12] = facts.No

	s.Chains = []facts.Chain{ecLeaf(elliptic.P521())}
	got = outcome(s, true)
	expect(t, got, facts.No, "Chrome 159")
	expect(t, got, facts.Yes, "Firefox 162", deb12, "Windows 11")

	s.Chains = append(s.Chains, rsaLeaf(2048)) // a second certificate for the others
	expect(t, outcome(s, true), facts.Yes, "Chrome 159")

	s = server(ecLeaf(elliptic.P384()), tlswire.TLS12)
	s.Suites[tlswire.TLS12], s.Curves12 = []uint16{0xc02b, 0xc02c}, []uint16{0x0017, 0x0018}
	got = outcome(s, true)
	expect(t, got, facts.No, "Android 7.0") // it knows P-256 only
	expect(t, got, facts.Yes, "Chrome 159", "Windows 8.1")

	// A key that is too weak to be trusted still makes a connection.
	s = server(rsaLeaf(1024), tlswire.TLS12)
	s.Suites[tlswire.TLS12], s.Curves12 = []uint16{0xc02f}, []uint16{0x0017}
	expect(t, outcome(s, true), facts.Yes, "Chrome 159", deb12, safari)
}

func TestShortDiffieHellman(t *testing.T) {
	s := server(rsaLeaf(2048), tlswire.TLS12)
	s.Suites[tlswire.TLS12], s.DHBits = []uint16{0x009e, 0x0033}, 1024
	got := outcome(s, true)
	expect(t, got, facts.No, deb11, deb13, "Chrome 159", "Go 1.27")
	expect(t, got, facts.Yes, "Java 8", java11, el7)

	// OpenSSL 3.0 offers RSA as well, but the server does not know that it
	// takes no short key: whoever chooses the cipher decides.
	s.Suites[tlswire.TLS12] = []uint16{0x009e, 0x009c}
	expect(t, outcome(s, true), facts.No, deb12)
	s.Suites[tlswire.TLS12] = []uint16{0x009c, 0x009e}
	expect(t, outcome(s, true), facts.Unknown, deb12)
	s.OwnOrder = facts.Yes
	expect(t, outcome(s, true), facts.Yes, deb12)
	s.OwnOrder = facts.No
	expect(t, outcome(s, true), facts.No, deb12)
	s.Suites[tlswire.TLS12], s.Curves12 = []uint16{0xc02f, 0x009e}, []uint16{0x0017}
	expect(t, outcome(s, true), facts.Yes, deb12)

	// Java only takes sizes that are a multiple of 64.
	s = server(rsaLeaf(2048), tlswire.TLS12)
	s.Suites[tlswire.TLS12], s.DHBits = []uint16{0x009e}, 2047
	got = outcome(s, true)
	expect(t, got, facts.No, "Java 8", java11, java8o)
	expect(t, got, facts.Yes, el7)
}

// A server that turned P-256 down was never seen choosing between ECDHE and
// DHE.
func TestFavoriteNotSeen(t *testing.T) {
	const deb12 = "curl / OpenSSL 3.0 (Debian 12)"
	s := server(rsaLeaf(2048), tlswire.TLS12)
	s.Suites[tlswire.TLS12] = []uint16{0xc02f, 0x009e}
	s.Curves12, s.DHBits, s.OwnOrder = []uint16{0x001d}, 1024, facts.Yes
	expect(t, outcome(s, true), facts.Yes, deb12)
	s.Refused12 = []uint16{0x0017}
	expect(t, outcome(s, true), facts.Unknown, deb12)
	expect(t, outcome(s, true), facts.Yes, "Chrome 159") // it has no DHE
	s.DHBits = 2048
	expect(t, outcome(s, true), facts.Yes, deb12)
}

func TestLongChain(t *testing.T) {
	leaf := rsaLeaf(2048)
	leaf.Certs[0].Raw = make([]byte, 33000)
	s := server(leaf, tlswire.TLS12)
	s.Suites[tlswire.TLS12], s.Curves12 = []uint16{0xc02f}, []uint16{0x0017}
	got := outcome(s, true)
	expect(t, got, facts.No, "Java 8", java11)
	expect(t, got, facts.Yes, java8o, "Chrome 159")
}

// The probe asks for every cipher once; one that an older version showed is
// not asked about again in TLS 1.2.
func TestCiphersSeenInOlderVersion(t *testing.T) {
	s := server(rsaLeaf(2048), tlswire.TLS11, tlswire.TLS12)
	s.Suites[tlswire.TLS12], s.Suites[tlswire.TLS11], s.Curves12 = []uint16{0xc028}, []uint16{0xc014}, []uint16{0x0017}
	expect(t, outcome(s, true), facts.Yes, "Go 1.27", "Chrome 159")

	// The answer in SSL 3.0 may come from another site.
	s = server(rsaLeaf(2048), tlswire.SSL30, tlswire.TLS12)
	s.Suites[tlswire.TLS12], s.Suites[tlswire.SSL30], s.Curves12 = []uint16{0x003d}, []uint16{0xc013}, []uint16{0x0017}
	expect(t, outcome(s, true), facts.No, "Go 1.27", "Chrome 159")
}

// crypto/x509 can't read every key, for example one on secp256k1.
func TestUnreadableKey(t *testing.T) {
	s := server(facts.Chain{Bad: "unsupported elliptic curve"}, tlswire.TLS12)
	s.Suites[tlswire.TLS12], s.Curves12 = []uint16{0xc02b}, []uint16{0x0017}
	expect(t, outcome(s, true), facts.Unknown, "Chrome 159", "Go 1.27")
	expect(t, outcome(s, true), facts.No, "Android 4.4")
}

// Windows 11 verifies signatures with P-521 but does not offer the curve. Some
// servers show it such a certificate all the same, others don't.
func TestCurveOfTheKeyNotOffered(t *testing.T) {
	s := server(ecLeaf(elliptic.P521()), tlswire.TLS12)
	s.Suites[tlswire.TLS12], s.Curves12 = []uint16{0xc02b}, []uint16{0x0017}
	got := outcome(s, true)
	expect(t, got, facts.Unknown, "Windows 11")
	expect(t, got, facts.No, "Chrome 159")
}

// What the server did not say is never turned into yes or no.
func TestUnknownStaysUnknown(t *testing.T) {
	s := server(rsaLeaf(2048), tlswire.TLS12)
	s.Suites[tlswire.TLS12], s.Curves12 = []uint16{0xc02f}, []uint16{0x0017}
	s.Versions[tlswire.TLS10] = facts.Unknown
	got := outcome(s, false)
	expect(t, got, facts.Unknown, "Windows 7", "Windows 8.1") // more ciphers may follow
	expect(t, got, facts.Yes, "Chrome 159")

	s.Versions[tlswire.TLS10] = facts.No
	expect(t, outcome(s, false), facts.No, "Windows 7")

	s.Versions[tlswire.TLS12] = facts.Unknown
	s.Suites = map[uint16][]uint16{}
	expect(t, outcome(s, false), facts.Unknown, "Chrome 159", "Java 8")
}

func TestBrowsersOnlyForWebsites(t *testing.T) {
	for _, r := range Check(server(rsaLeaf(2048), tlswire.TLS12), false, true) {
		if strings.HasPrefix(r.Name, "Chrome") || strings.HasPrefix(r.Name, "Edge") || strings.HasPrefix(r.Name, "Firefox") {
			t.Errorf("%s does not read mail", r.Name)
		}
	}
}

// Every entry must say where it comes from and use only known numbers.
func TestData(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range All {
		if len(c.Source) == 0 || c.Year < 2009 || seen[c.Name] {
			t.Errorf("%s: source %v, year %d, twice %v", c.Name, c.Source, c.Year, seen[c.Name])
		}
		seen[c.Name] = true
		if len(c.Versions) == 0 || len(c.Suites) < 10 || len(c.Groups) == 0 {
			t.Errorf("%s is not complete", c.Name)
		}
		for _, id := range append(slices.Clone(c.Suites), c.MaybeSuites...) {
			if strings.HasPrefix(tlswire.Lookup(id).Name, "0x") {
				t.Errorf("%s: cipher %04x is in no registry", c.Name, id)
			}
		}
		for _, id := range append(slices.Clone(c.Groups), c.MaybeGroups...) {
			if strings.HasPrefix(tlswire.LookupGroup(id).Name, "0x") {
				t.Errorf("%s: group %04x is in no registry", c.Name, id)
			}
		}
		if slices.Contains(c.Versions, tlswire.TLS13) != (len(c.Signatures) > 0) {
			t.Errorf("%s: TLS 1.3 needs the list of signatures", c.Name)
		}
	}
}
