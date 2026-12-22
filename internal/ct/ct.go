// Package ct checks Certificate Transparency: does a certificate carry enough
// valid proofs (SCTs) for Chrome and Apple? Browsers refuse a public
// certificate that doesn't.
package ct

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/Aycan214/padlockgo/internal/data"
	"github.com/Aycan214/padlockgo/internal/i18n"
)

var oidSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// SCT is a signed promise of a log to publish a certificate.
type SCT struct {
	LogID     [32]byte
	Time      time.Time
	Embedded  bool // inside the certificate, not from the TLS handshake
	raw       []byte
	ext       []byte
	sigAlg    uint16
	signature []byte

	// Log is nil if the log is in neither vendor's list.
	Log *data.Log
	// Err says why the signature is not valid.
	Err error
	// Unchecked: the issuer certificate was not available to check it with.
	Unchecked bool
}

// ParseList reads the TLS encoding of a list of SCTs.
func ParseList(b []byte) ([]SCT, error) {
	s := cryptobyte.String(b)
	var list cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&list) || !s.Empty() {
		return nil, errors.New("malformed SCT list")
	}
	var out []SCT
	for !list.Empty() {
		var one cryptobyte.String
		if !list.ReadUint16LengthPrefixed(&one) {
			return nil, errors.New("malformed SCT list")
		}
		t, err := parse(one)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

func parse(b []byte) (SCT, error) {
	s := cryptobyte.String(b)
	t := SCT{raw: b}
	var version uint8
	var ms uint64
	var ext, sig cryptobyte.String
	if !s.ReadUint8(&version) || version != 0 || !s.CopyBytes(t.LogID[:]) || !s.ReadUint64(&ms) || !s.ReadUint16LengthPrefixed(&ext) ||
		!s.ReadUint16(&t.sigAlg) || !s.ReadUint16LengthPrefixed(&sig) || !s.Empty() {
		return t, errors.New("malformed SCT")
	}
	if ms > 1<<53 {
		return t, errors.New("malformed SCT time")
	}
	t.Time, t.ext, t.signature = time.UnixMilli(int64(ms)).UTC(), ext, sig
	return t, nil
}

// Embedded reads the SCTs inside a certificate.
func Embedded(c *x509.Certificate) ([]SCT, error) {
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(oidSCTList) {
			continue
		}
		var inner []byte
		if rest, err := asn1.Unmarshal(ext.Value, &inner); err != nil || len(rest) > 0 {
			return nil, errors.New("malformed SCT extension")
		}
		list, err := ParseList(inner)
		for i := range list {
			list[i].Embedded = true
		}
		return list, err
	}
	return nil, nil
}

// Earliest is when the certificate was issued at the latest: the time of its
// oldest embedded SCT, or its first day of validity.
func Earliest(c *x509.Certificate) time.Time {
	list, err := Embedded(c)
	if err != nil || len(list) == 0 {
		return c.NotBefore
	}
	t := list[0].Time
	for _, s := range list {
		if s.Time.Before(t) {
			t = s.Time
		}
	}
	return t
}

// Collect gathers the SCTs of a certificate and of the handshake, finds their
// logs and checks the signatures. issuer may be nil.
func Collect(leaf, issuer *x509.Certificate, handshake [][]byte, logs []data.Log) ([]SCT, error) {
	list, err := Embedded(leaf)
	for _, b := range handshake {
		if t, e := parse(b); e == nil {
			list = append(list, t)
		} else if err == nil {
			err = e
		}
	}
	for i := range list {
		t := &list[i]
		k := slices.IndexFunc(logs, func(l data.Log) bool { return bytes.Equal(l.ID, t.LogID[:]) })
		if k < 0 {
			continue
		}
		t.Log = &logs[k]
		if t.Embedded && issuer == nil {
			t.Unchecked = true
			continue
		}
		t.Err = t.verify(leaf, issuer)
	}
	return list, err
}

func (t *SCT) verify(leaf, issuer *x509.Certificate) error {
	pub, err := x509.ParsePKIXPublicKey(t.Log.Key)
	if err != nil {
		return fmt.Errorf("the key of the log can't be read: %w", err)
	}
	signed := []byte{0, 0} // v1, certificate_timestamp
	signed = binary.BigEndian.AppendUint64(signed, uint64(t.Time.UnixMilli()))
	if t.Embedded {
		tbs, err := withoutSCTs(leaf.RawTBSCertificate)
		if err != nil {
			return err
		}
		hash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
		signed = append(append(signed, 0, 1), hash[:]...)
		signed = append24(signed, tbs)
	} else {
		signed = append24(append(signed, 0, 0), leaf.Raw)
	}
	signed = binary.BigEndian.AppendUint16(signed, uint16(len(t.ext)))
	signed = append(signed, t.ext...)
	sum := sha256.Sum256(signed)
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(key, sum[:], t.signature) {
			return nil
		}
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], t.signature) == nil {
			return nil
		}
	}
	return errors.New("the signature is not valid")
}

func append24(dst, b []byte) []byte {
	return append(append(dst, byte(len(b)>>16), byte(len(b)>>8), byte(len(b))), b...)
}

// withoutSCTs rebuilds what the CA sent to the logs: the certificate before
// the SCT list was added.
func withoutSCTs(tbs []byte) ([]byte, error) {
	bad := errors.New("the certificate can't be taken apart")
	in := cryptobyte.String(tbs)
	var body cryptobyte.String
	if !in.ReadASN1(&body, cbasn1.SEQUENCE) {
		return nil, bad
	}
	extTag := cbasn1.Tag(3).Constructed().ContextSpecific()
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for !body.Empty() {
			var el cryptobyte.String
			var tag cbasn1.Tag
			if !body.ReadAnyASN1Element(&el, &tag) {
				b.SetError(bad)
				return
			}
			if tag != extTag {
				b.AddBytes(el)
				continue
			}
			var wrap, exts cryptobyte.String
			if !el.ReadASN1(&wrap, extTag) || !wrap.ReadASN1(&exts, cbasn1.SEQUENCE) {
				b.SetError(bad)
				return
			}
			b.AddASN1(extTag, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					for !exts.Empty() {
						var ext, inner cryptobyte.String
						var id asn1.ObjectIdentifier
						if !exts.ReadASN1Element(&ext, cbasn1.SEQUENCE) {
							b.SetError(bad)
							return
						}
						c := ext
						if !c.ReadASN1(&inner, cbasn1.SEQUENCE) || !inner.ReadASN1ObjectIdentifier(&id) {
							b.SetError(bad)
							return
						}
						if !id.Equal(oidSCTList) {
							b.AddBytes(ext)
						}
					}
				})
			})
		}
	})
	return b.Bytes()
}

// Problem says, in the output language, why a policy is not met. Empty means
// that it is.
type Problem string

// current lists the states in which a log is still in use.
func current(state string) bool {
	return state == "qualified" || state == "usable" || state == "readonly"
}

// Check applies the policies of Chrome and Apple at now. They are alike: two
// SCTs up to 180 days of validity and three above, from two operators, one of
// them from a log that is still in use. Apple's older demand for one RFC 6962
// log ended with version 1.1 of its policy (5 November 2026).
// Sources: googlechrome.github.io/CertificateTransparency/ct_policy.html and
// github.com/apple/apple-root-program/blob/main/ct/ct-policy.md.
func Check(leaf *x509.Certificate, list []SCT, now time.Time) (chrome, apple Problem) {
	chrome = policy(leaf, list, now, func(l *data.Log) data.LogState { return l.Chrome })
	apple = policy(leaf, list, now, func(l *data.Log) data.LogState { return l.Apple })
	return chrome, apple
}

func policy(leaf *x509.Certificate, list []SCT, now time.Time, state func(*data.Log) data.LogState) Problem {
	need := 2
	if leaf.NotAfter.Sub(leaf.NotBefore) > 180*24*time.Hour {
		need = 3
	}
	if len(list) == 0 {
		return Problem(i18n.T("it carries no timestamp (SCT) at all"))
	}
	type tally struct {
		logs, operators map[string]bool
		current         bool
	}
	count := func(embedded bool) tally {
		t := tally{logs: map[string]bool{}, operators: map[string]bool{}}
		for _, s := range list {
			if s.Embedded != embedded || s.Log == nil || s.Err != nil || s.Time.After(now) {
				continue
			}
			st := state(s.Log)
			ok := current(st.State)
			// A retired log still counts for what it promised before that.
			if !ok && (!embedded || st.State != "retired" || !s.Time.Before(st.Since)) {
				continue
			}
			t.current = t.current || ok
			t.logs[string(s.Log.ID)], t.operators[s.Log.Operator] = true, true
		}
		return t
	}
	judge := func(t tally, need int) Problem {
		switch {
		case len(t.logs) < need:
			return Problem(i18n.Tf("%d valid timestamp(s), %d needed", len(t.logs), need))
		case len(t.operators) < 2:
			return Problem(i18n.T("all timestamps come from one log operator, two are needed"))
		case !t.current:
			return Problem(i18n.T("no timestamp comes from a log that is still in use"))
		}
		return ""
	}
	inside := judge(count(true), need)
	if inside == "" || judge(count(false), 2) == "" {
		return ""
	}
	return inside
}
