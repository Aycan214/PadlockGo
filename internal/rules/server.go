package rules

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

func (e *eval) protocol() {
	t := e.h.TLS
	v := func(id uint16) facts.State { return t.Versions[id] }
	legacyOnly := v(tlswire.TLS12) == facts.No && v(tlswire.TLS13) == facts.No
	if v(tlswire.SSL20) == facts.Yes {
		e.add("protocol.sslv2", "", i18n.T("The server answered an SSL 2.0 greeting with its ciphers."))
	}
	if v(tlswire.SSL30) == facts.Yes {
		e.add("protocol.sslv3", "", i18n.T("The server completed the first step of an SSL 3.0 handshake."))
	}
	var old []string
	for _, id := range []uint16{tlswire.TLS10, tlswire.TLS11} {
		if v(id) == facts.Yes {
			old = append(old, tlswire.VersionName(id))
		}
	}
	switch {
	case legacyOnly:
		if v(tlswire.SSL30) == facts.Yes {
			old = append([]string{"SSL 3.0"}, old...)
		}
		if v(tlswire.SSL20) == facts.Yes {
			old = append([]string{"SSL 2.0"}, old...)
		}
		f := e.add("protocol.legacy-only", "", i18n.Tf("It accepts only %s.", strings.Join(old, ", ")))
		f.Clients = []string{"Chrome", "Edge", "Firefox", "Safari"}
	case len(old) > 0:
		e.add("protocol.legacy-tls", "", i18n.Tf("Accepted: %s.", strings.Join(old, ", ")))
	}
	if v(tlswire.TLS13) == facts.No && v(tlswire.TLS12) == facts.Yes {
		e.add("protocol.no-tls13", "", i18n.T("The newest version it accepts is TLS 1.2."))
	}
	if t.Compression == facts.Yes {
		e.add("protocol.compression", "", i18n.T("The server chose DEFLATE compression."))
	}
	if t.SecureReneg == facts.No {
		e.add("protocol.no-secure-renegotiation", "", i18n.T("Its answer has no renegotiation_info extension."))
	}
}

// browserSuites are the TLS 1.2 suites in the ClientHello of Edge 159 and
// Firefox 153, recorded in December 2026, and 0xc009 from older ones.
var browserSuites = []uint16{
	0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, // ECDHE with GCM or ChaCha20
	0xc009, 0xc00a, 0xc013, 0xc014, // ECDHE with CBC and SHA-1
	0x009c, 0x009d, 0x002f, 0x0035, // RSA
}

// noBrowser: a website whose TLS 1.2 ciphers are known and strange to browsers.
func (e *eval) noBrowser() bool {
	t := e.h.TLS
	known := t.Suites[tlswire.TLS12]
	return e.h.Web != nil && !t.Partial && len(e.h.Gaps) == 0 && len(known) > 0 &&
		t.Versions[tlswire.TLS12] == facts.Yes && t.Versions[tlswire.TLS13] == facts.No &&
		!slices.ContainsFunc(known, func(id uint16) bool { return slices.Contains(browserSuites, id) })
}

func (e *eval) cipher() {
	t := e.h.TLS
	var broken, triple, static, weakStatic, dhe []string
	var forward, aead12, any12 bool
	for _, version := range []uint16{tlswire.TLS12, tlswire.TLS11, tlswire.TLS10, tlswire.SSL30} {
		for _, id := range t.Suites[version] {
			s := tlswire.Lookup(id)
			forward = forward || s.ForwardSecret() && !s.Broken()
			if version == tlswire.TLS12 {
				any12 = true
				aead12 = aead12 || s.AEAD
			}
			put := func(list *[]string) {
				if !slices.Contains(*list, s.Name) {
					*list = append(*list, s.Name)
				}
			}
			switch {
			case s.Broken():
				put(&broken)
			case s.Enc == "3DES":
				put(&triple)
			case static12(s):
				put(&static)
			case s.Kx == "DHE":
				put(&dhe)
			}
			if static12(s) && (s.Broken() || s.Enc == "3DES") {
				put(&weakStatic)
			}
		}
	}
	if e.noBrowser() {
		f := e.add("cipher.legacy-only", "", i18n.Tf("It accepts only %s.", some(suiteNames(t.Suites[tlswire.TLS12]), 6)))
		f.Clients = []string{"Chrome", "Edge", "Firefox"}
	}
	if len(broken) > 0 {
		e.add("cipher.broken", "", i18n.Tf("Accepted: %s.", some(broken, 6)))
	}
	if len(triple) > 0 {
		e.add("cipher.3des", "", i18n.Tf("Accepted: %s.", some(triple, 6)))
	}
	if len(static) > 0 {
		f := e.add("cipher.static-rsa", "", i18n.Tf("Accepted: %s.", some(append(static, weakStatic...), 6)))
		if !forward && !t.Partial && t.Versions[tlswire.TLS13] == facts.No {
			f.Severity = high
			f.Evidence += " " + i18n.T("There is nothing better on offer, and modern clients such as Go no longer connect this way.")
		}
	} else if len(weakStatic) > 0 {
		// The second fault of a cipher that is reported anyway.
		e.add("cipher.static-rsa", "", i18n.Tf("Accepted: %s.", some(weakStatic, 6))+" "+
			i18n.T("These ciphers are weak in themselves and reported for that; taking them off the list fixes this as well."))
	}
	switch {
	case t.DHBits > 1024 && !prime(t):
		e.add("cipher.unsafe-dh", "", i18n.Tf("The %d-bit number in use is not a prime, so the key exchange can be broken.", t.DHBits)).Severity = high
	case t.DHBits > 0 && t.DHBits < 2048:
		f := e.add("cipher.weak-dh", "", i18n.Tf("The server uses a %d-bit group.", t.DHBits))
		if t.DHBits > 1024 {
			f.Severity = medium
		}
	case len(dhe) > 0 && e.group(t):
	case len(dhe) > 0:
		e.add("cipher.dhe", "", i18n.Tf("Accepted: %s.", some(dhe, 6)))
	}
	if any12 && !aead12 && !t.Partial {
		e.add("cipher.no-aead", "", i18n.Tf("Accepted in TLS 1.2: %s.", some(suiteNames(t.Suites[tlswire.TLS12]), 6)))
	}
	if t.Versions[tlswire.TLS13] == facts.Yes && t.PostQuantum == facts.No {
		text := i18n.Tf("Groups on offer: %s.", some(groupNames(t.Groups), 6))
		if t.Partial {
			text = i18n.T("It refuses X25519MLKEM768 and the other hybrid groups.")
		}
		e.add("cipher.no-post-quantum", "", text)
	}
}

// static12: the key exchange rests on the key of the certificate alone.
func static12(s tlswire.Suite) bool { return s.Kx == "RSA" || s.Kx == "DH" || s.Kx == "ECDH" }

func suiteNames(ids []uint16) []string {
	var out []string
	for _, id := range ids {
		out = append(out, tlswire.Lookup(id).Name)
	}
	return out
}

func groupNames(ids []uint16) []string {
	var out []string
	for _, id := range ids {
		out = append(out, tlswire.LookupGroup(id).Name)
	}
	return out
}

//go:embed tlsref6.json
var tlsrefJSON []byte

type guideline struct {
	Versions []string `json:"tls_versions"`
	Suites   []string `json:"ciphersuites"`
	Ciphers  struct {
		IANA []string `json:"iana"`
	} `json:"ciphers"`
	Groups []string `json:"tls_curves"`
}

// Policies are the guidelines --policy knows.
var Policies = []string{"modern", "intermediate"}

func loadPolicy(name string) (guideline, error) {
	var doc struct {
		Configurations map[string]guideline `json:"configurations"`
	}
	if err := json.Unmarshal(tlsrefJSON, &doc); err != nil {
		return guideline{}, err
	}
	g, ok := doc.Configurations[name]
	if !ok {
		return g, fmt.Errorf("unknown policy %q", name)
	}
	return g, nil
}

// groupAlias maps the names of the guideline to the ones used here.
var groupAlias = map[string]string{"prime256v1": "secp256r1"}

func (e *eval) policy() {
	if e.Policy == "" {
		return
	}
	g, err := loadPolicy(e.Policy)
	if err != nil {
		return // refused before the scan
	}
	t := e.h.TLS
	var wrong []string
	for _, v := range []uint16{tlswire.SSL30, tlswire.TLS10, tlswire.TLS11, tlswire.TLS12, tlswire.TLS13} {
		name := strings.ReplaceAll(strings.Replace(tlswire.VersionName(v), "TLS ", "TLSv", 1), "SSL 3.0", "SSLv3")
		listed := slices.Contains(g.Versions, name)
		switch {
		case !listed && t.Versions[v] == facts.Yes:
			wrong = append(wrong, i18n.Tf("%s is on", tlswire.VersionName(v)))
		case listed && t.Versions[v] == facts.No:
			wrong = append(wrong, i18n.Tf("%s is off", tlswire.VersionName(v)))
		}
	}
	var extra []string
	for v, list := range t.Suites {
		for _, id := range list {
			name := tlswire.Lookup(id).Name
			if !slices.Contains(g.Ciphers.IANA, name) && !slices.Contains(g.Suites, name) && !slices.Contains(extra, name) && v != tlswire.SSL30 {
				extra = append(extra, name)
			}
		}
	}
	slices.Sort(extra)
	if len(extra) > 0 {
		wrong = append(wrong, i18n.Tf("ciphers that are not in the guideline: %s", some(extra, 4)))
	}
	allowed := make([]string, 0, len(g.Groups))
	for _, n := range g.Groups {
		if a := groupAlias[n]; a != "" {
			n = a
		}
		allowed = append(allowed, n)
	}
	var other []string
	for _, n := range groupNames(t.Groups) {
		if !slices.Contains(allowed, n) {
			other = append(other, n)
		}
	}
	if len(other) > 0 {
		wrong = append(wrong, i18n.Tf("groups that are not in the guideline: %s", some(other, 4)))
	}
	if t.Versions[tlswire.TLS13] == facts.Yes && len(t.Groups) > 0 && !slices.Contains(groupNames(t.Groups), "X25519MLKEM768") && (!t.Partial || t.PostQuantum == facts.No) {
		wrong = append(wrong, i18n.T("X25519MLKEM768 is missing"))
	}
	if len(wrong) > 0 {
		e.add("cipher.policy", e.Policy, i18n.Tf("Compared with TLSRef 6.0 %s: %s.", e.Policy, strings.Join(wrong, "; ")))
	}
}

// prime reports whether the Diffie-Hellman modulus is a prime, or was not
// tested.
func prime(t *facts.TLS) bool {
	return len(t.DHPrime) == 0 || t.DHBits > 4096 || new(big.Int).SetBytes(t.DHPrime).ProbablyPrime(20)
}

// group reports a Diffie-Hellman group that is large enough and a prime, but
// not built the way it should be.
func (e *eval) group(t *facts.TLS) bool {
	if len(t.DHPrime) == 0 || t.DHBits > 4096 { // too slow to test
		return false
	}
	if q := new(big.Int).Rsh(new(big.Int).SetBytes(t.DHPrime), 1); q.ProbablyPrime(20) {
		return false
	}
	f := e.add("cipher.unsafe-dh", "", i18n.Tf("The %d-bit prime is not a safe prime, so nobody can tell from outside how strong the group is.", t.DHBits))
	f.Confidence = scanner.ConfidenceLikely
	return true
}
