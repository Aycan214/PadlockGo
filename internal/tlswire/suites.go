package tlswire

import (
	"fmt"
	"slices"
	"strings"
)

// Suite is what the name of a cipher suite says about it.
type Suite struct {
	ID   uint16
	Name string
	// Kx is the key exchange: RSA, DH, DHE, ECDH, ECDHE, DH_anon, ECDH_anon,
	// PSK, SRP, KRB5, TLS13 or other.
	Kx string
	// Auth is how the server proves its identity: RSA, ECDSA, DSS, anon, any.
	Auth   string
	Export bool
	// Enc is the cipher: NULL, RC4, RC2, DES, 3DES, IDEA, SEED, AES, ...
	Enc  string
	AEAD bool
}

// Lookup describes a suite. An ID that is in no registry gets a hex name.
func Lookup(id uint16) Suite {
	name, ok := suiteNames[id]
	if !ok {
		return Suite{ID: id, Name: fmt.Sprintf("0x%04X", id), Kx: "other", Auth: "any", Enc: "other"}
	}
	s := Suite{ID: id, Name: name, Export: strings.Contains(name, "EXPORT")}
	body := strings.TrimPrefix(name, "TLS_")
	kx, enc, found := strings.Cut(body, "_WITH_")
	if !found {
		kx, enc = "TLS13", body
	}
	s.Kx, s.Auth = keyExchange(kx)
	s.Enc = encryption(enc)
	s.AEAD = strings.Contains(enc, "_GCM") || strings.Contains(enc, "_CCM") || strings.Contains(enc, "POLY1305") || strings.Contains(enc, "AEGIS") || strings.Contains(enc, "MGM")
	return s
}

func keyExchange(kx string) (exchange, auth string) {
	if i := strings.Index(kx, "_EXPORT"); i >= 0 {
		kx = kx[:i]
	}
	switch kx {
	case "TLS13":
		return "TLS13", "any"
	case "NULL":
		return "NULL", "anon"
	case "RSA":
		return "RSA", "RSA"
	case "DH_RSA":
		return "DH", "RSA"
	case "DH_DSS":
		return "DH", "DSS"
	case "DHE_RSA":
		return "DHE", "RSA"
	case "DHE_DSS":
		return "DHE", "DSS"
	case "DH_anon":
		return "DH_anon", "anon"
	case "ECDH_ECDSA":
		return "ECDH", "ECDSA"
	case "ECDH_RSA":
		return "ECDH", "RSA"
	case "ECDHE_ECDSA":
		return "ECDHE", "ECDSA"
	case "ECDHE_RSA":
		return "ECDHE", "RSA"
	case "ECDH_anon":
		return "ECDH_anon", "anon"
	}
	switch {
	case strings.Contains(kx, "PSK"):
		return "PSK", "any"
	case strings.HasPrefix(kx, "SRP"):
		return "SRP", "any"
	case strings.HasPrefix(kx, "KRB5"):
		return "KRB5", "any"
	}
	return "other", "any"
}

func encryption(enc string) string {
	switch {
	case strings.HasPrefix(enc, "NULL"), enc == "SHA256_SHA256", enc == "SHA384_SHA384":
		return "NULL"
	case strings.HasPrefix(enc, "RC4"):
		return "RC4"
	case strings.HasPrefix(enc, "RC2"):
		return "RC2"
	case strings.HasPrefix(enc, "3DES"):
		return "3DES"
	case strings.HasPrefix(enc, "DES"):
		return "DES"
	}
	for _, name := range []string{"AES", "CHACHA20", "CAMELLIA", "ARIA", "IDEA", "SEED", "SM4", "AEGIS"} {
		if strings.HasPrefix(enc, name) {
			return name
		}
	}
	return "other"
}

// Broken reports whether the suite gives no real protection: no encryption,
// no authentication, or a cipher that can be broken.
func (s Suite) Broken() bool {
	switch s.Enc {
	case "NULL", "RC4", "RC2", "DES":
		return true
	}
	return s.Export || s.Auth == "anon"
}

// ForwardSecret reports whether a stolen server key can't decrypt recorded
// traffic.
func (s Suite) ForwardSecret() bool {
	switch s.Kx {
	case "DHE", "ECDHE", "DH_anon", "ECDH_anon", "TLS13":
		return true
	}
	return false
}

// Since is the oldest version that can use the suite.
func (s Suite) Since() uint16 {
	switch {
	case s.Kx == "TLS13":
		return TLS13
	case s.AEAD, strings.HasSuffix(s.Name, "_SHA256"), strings.HasSuffix(s.Name, "_SHA384"):
		return TLS12
	case strings.HasPrefix(s.Kx, "ECDH"):
		return TLS10
	}
	return SSL30
}

// probeable suites are the ones a server can pick for a client it doesn't
// know: PSK, SRP and Kerberos need a shared secret first.
func (s Suite) probeable() bool {
	switch s.Kx {
	case "RSA", "DH", "DHE", "ECDH", "ECDHE", "DH_anon", "ECDH_anon":
		return s.Enc != "other"
	}
	return false
}

// Suites13 are the TLS 1.3 cipher suites, in the order most clients use.
var Suites13 = []uint16{0x1301, 0x1302, 0x1303, 0x1304, 0x1305}

var strong12, weak12 []uint16

func init() {
	for id := range suiteNames {
		s := Lookup(id)
		if !s.probeable() {
			continue
		}
		if s.AEAD && s.Kx == "ECDHE" {
			strong12 = append(strong12, id)
		} else if s.Broken() || s.Enc == "3DES" {
			weak12 = append(weak12, id)
		}
	}
	slices.Sort(strong12)
	slices.Sort(weak12)
}

// WeakSuites are the suites no server should accept: broken ones and 3DES.
func WeakSuites() []uint16 { return slices.Clone(weak12) }

// OtherSuites are the TLS 1.0–1.2 suites that are not in WeakSuites, strong
// ones first.
func OtherSuites() []uint16 {
	out := slices.Clone(strong12)
	var rest []uint16
	for id := range suiteNames {
		if Lookup(id).probeable() && !slices.Contains(strong12, id) && !slices.Contains(weak12, id) {
			rest = append(rest, id)
		}
	}
	slices.Sort(rest)
	return append(out, rest...)
}

// Group is a named group for the key exchange.
type Group struct {
	ID   uint16
	Name string
	// PostQuantum groups protect today's traffic from tomorrow's quantum
	// computers.
	PostQuantum bool
}

var groups = []Group{
	{0x11ec, "X25519MLKEM768", true},
	{0x11eb, "SecP256r1MLKEM768", true},
	{0x11ed, "SecP384r1MLKEM1024", true},
	{0x001d, "X25519", false},
	{0x0017, "secp256r1", false},
	{0x0018, "secp384r1", false},
	{0x0019, "secp521r1", false},
	{0x001e, "X448", false},
	{0x001f, "brainpoolP256r1tls13", false},
	{0x0020, "brainpoolP384r1tls13", false},
	{0x0021, "brainpoolP512r1tls13", false},
	{0x0100, "ffdhe2048", false},
	{0x0101, "ffdhe3072", false},
	{0x0102, "ffdhe4096", false},
	{0x0103, "ffdhe6144", false},
	{0x0104, "ffdhe8192", false},
	{0x0200, "MLKEM512", true},
	{0x0201, "MLKEM768", true},
	{0x0202, "MLKEM1024", true},
	// The draft that Chrome 124–130 used. No current client offers it, so it
	// does not count as post-quantum protection.
	{0x6399, "X25519Kyber768Draft00", false},
}

var legacyGroups = []Group{
	{0x0001, "sect163k1", false}, {0x0002, "sect163r1", false}, {0x0003, "sect163r2", false},
	{0x0006, "sect233k1", false}, {0x0007, "sect233r1", false}, {0x0009, "sect283k1", false},
	{0x000a, "sect283r1", false}, {0x000b, "sect409k1", false}, {0x000c, "sect409r1", false},
	{0x000d, "sect571k1", false}, {0x000e, "sect571r1", false}, {0x000f, "secp160k1", false},
	{0x0010, "secp160r1", false}, {0x0011, "secp160r2", false}, {0x0012, "secp192k1", false},
	{0x0013, "secp192r1", false}, {0x0014, "secp224k1", false}, {0x0015, "secp224r1", false},
	{0x0016, "secp256k1", false}, {0x001a, "brainpoolP256r1", false},
	{0x001b, "brainpoolP384r1", false}, {0x001c, "brainpoolP512r1", false},
}

// Groups13 are the groups to ask a TLS 1.3 server about.
func Groups13() []uint16 {
	var out []uint16
	for _, g := range groups {
		out = append(out, g.ID)
	}
	return out
}

// Groups12 are the curves to offer in TLS 1.0–1.2.
func Groups12() []uint16 {
	out := []uint16{0x001d, 0x0017, 0x0018, 0x0019, 0x001e}
	for _, g := range legacyGroups {
		out = append(out, g.ID)
	}
	return out
}

// LookupGroup describes a group.
func LookupGroup(id uint16) Group {
	for _, list := range [][]Group{groups, legacyGroups} {
		for _, g := range list {
			if g.ID == id {
				return g
			}
		}
	}
	return Group{ID: id, Name: fmt.Sprintf("0x%04X", id)}
}

// VersionName is "TLS 1.2" for 0x0303.
func VersionName(v uint16) string {
	switch v {
	case SSL20:
		return "SSL 2.0"
	case SSL30:
		return "SSL 3.0"
	case TLS10:
		return "TLS 1.0"
	case TLS11:
		return "TLS 1.1"
	case TLS12:
		return "TLS 1.2"
	case TLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04X", v)
}
