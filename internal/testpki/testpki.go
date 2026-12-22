// Package testpki makes certificates for tests: CAs, chains and all the ways
// a certificate can be wrong. Only tests import it.
package testpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"sync"
	"time"

	"github.com/Aycan214/padlockgo/internal/data"
)

// Now is the day all tests live on.
var Now = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// Day is 24 hours.
const Day = 24 * time.Hour

// Key names a kind of key.
type Key string

// The kinds of keys.
const (
	P224    Key = "P-224"
	P256    Key = "P-256"
	P384    Key = "P-384"
	RSA1024 Key = "RSA 1024"
	RSA2048 Key = "RSA 2048"
)

var (
	mu      sync.Mutex
	rsaKeys = map[Key]*rsa.PrivateKey{}
	serial  = big.NewInt(1000)
)

// NewKey makes a key. RSA keys are shared, because they take long to make.
func NewKey(k Key) crypto.Signer {
	switch k {
	case P224, P256, P384:
		curve := map[Key]elliptic.Curve{P224: elliptic.P224(), P256: elliptic.P256(), P384: elliptic.P384()}[k]
		return must(ecdsa.GenerateKey(curve, rand.Reader))
	}
	mu.Lock()
	defer mu.Unlock()
	if rsaKeys[k] == nil {
		rsaKeys[k] = must(rsa.GenerateKey(rand.Reader, map[Key]int{RSA1024: 1024, RSA2048: 2048}[k]))
	}
	return rsaKeys[k]
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Pair is a certificate with its key.
type Pair struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// Option changes a certificate before it is signed.
type Option func(*x509.Certificate)

// Valid sets the validity. The last second belongs to it, so days is exact.
func Valid(from time.Time, days int) Option {
	return func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = from, from.Add(time.Duration(days)*Day-time.Second)
	}
}

// Until sets the last day of a certificate that lasts days.
func Until(to time.Time, days int) Option {
	return Valid(to.Add(-time.Duration(days)*Day+time.Second), days)
}

// Make signs a certificate for key with parent, or with itself if parent is
// nil.
func Make(tmpl *x509.Certificate, parent *Pair, key crypto.Signer, opts ...Option) *Pair {
	mu.Lock()
	serial = new(big.Int).Add(serial, big.NewInt(1))
	tmpl.SerialNumber = serial
	mu.Unlock()
	for _, o := range opts {
		o(tmpl)
	}
	signer := parent
	if signer == nil {
		signer = &Pair{Cert: tmpl, Key: key}
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, signer.Cert, key.Public(), signer.Key))
	return &Pair{Cert: must(x509.ParseCertificate(der)), Key: key}
}

func caTemplate(name string) *x509.Certificate {
	return &x509.Certificate{
		Subject: pkix.Name{CommonName: name, Organization: []string{"Test Trust"}}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotBefore: Now.AddDate(-3, 0, 0), NotAfter: Now.AddDate(7, 0, 0),
	}
}

// Root makes a self-signed CA.
func Root(name string, key Key, opts ...Option) *Pair {
	return Make(caTemplate(name), nil, NewKey(key), opts...)
}

// CA makes a CA below p.
func (p *Pair) CA(name string, key Key, opts ...Option) *Pair {
	return Make(caTemplate(name), p, NewKey(key), opts...)
}

// Leaf makes a server certificate: 90 days, issued 10 days ago, P-256.
func (p *Pair) Leaf(names []string, opts ...Option) *Pair {
	return p.LeafKey(P256, names, opts...)
}

// LeafKey is Leaf with another key.
func (p *Pair) LeafKey(key Key, names []string, opts ...Option) *Pair {
	return Make(leafTemplate(names), p, NewKey(key), opts...)
}

// SelfSigned makes a server certificate that signed itself.
func SelfSigned(names []string, opts ...Option) *Pair {
	return Make(leafTemplate(names), nil, NewKey(P256), opts...)
}

func leafTemplate(names []string) *x509.Certificate {
	t := &x509.Certificate{DNSNames: names, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	if len(names) > 0 {
		t.Subject.CommonName = names[0]
	}
	Valid(Now.Add(-10*Day), 90)(t)
	return t
}

// Bundle is a data bundle in which every store trusts roots.
func Bundle(roots ...*Pair) *data.Bundle {
	b := &data.Bundle{BuiltAt: Now, LogListAt: Now, CAA: map[string][]string{}}
	for _, r := range roots {
		b.Roots = append(b.Roots, data.Root{DER: r.Cert.Raw, Name: r.Cert.Subject.CommonName, Cert: r.Cert,
			Stores: map[data.Store]data.Entry{data.Chrome: {}, data.Mozilla: {}, data.Apple: {}, data.Microsoft: {}}})
	}
	return b
}

// PEM writes certificates as a chain file.
func PEM(pairs ...*Pair) []byte {
	var out []byte
	for _, p := range pairs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Cert.Raw})...)
	}
	return out
}

// KeyPEM writes the private key.
func (p *Pair) KeyPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(p.Key))})
}
