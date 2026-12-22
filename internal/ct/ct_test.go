package ct

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/padlockgo/internal/certfile"
	"github.com/Aycan214/padlockgo/internal/data"
	"github.com/Aycan214/padlockgo/internal/testpki"
)

var now = testpki.Now

// The signatures of real logs on real certificates of 22 December 2026.
func TestRealCertificates(t *testing.T) {
	b, err := data.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"letsencrypt.org", "github.com", "www.cloudflare.com"} {
		raw, err := os.ReadFile("testdata/" + name + ".pem")
		if err != nil {
			t.Fatal(err)
		}
		chain, err := certfile.Certificates(raw)
		if err != nil {
			t.Fatal(err)
		}
		list, err := Collect(chain[0], chain[1], nil, b.Logs)
		if err != nil || len(list) < 2 {
			t.Errorf("%s: %d SCTs, %v", name, len(list), err)
		}
		for _, s := range list {
			if s.Log == nil || s.Err != nil || !s.Embedded {
				t.Errorf("%s: %+v", name, s)
			}
		}
		if chrome, apple := Check(chain[0], list, now); chrome != "" || apple != "" {
			t.Errorf("%s: Chrome %q, Apple %q", name, chrome, apple)
		}
		// With the wrong issuer the same signatures must fail.
		list, _ = Collect(chain[0], chain[0], nil, b.Logs)
		for _, s := range list {
			if s.Err == nil {
				t.Errorf("%s: a signature was accepted for another issuer", name)
			}
		}
	}
}

type testLog struct {
	key *ecdsa.PrivateKey
	log data.Log
}

func newLog(name, operator, state string) *testLog {
	k := testpki.NewKey(testpki.P256).(*ecdsa.PrivateKey)
	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	id := sha256.Sum256(pub)
	st := data.LogState{State: state, Since: now.AddDate(0, -1, 0)}
	return &testLog{k, data.Log{ID: id[:], Key: pub, Name: name, Operator: operator, Tiled: true, Chrome: st, Apple: st}}
}

// sign makes an SCT for the certificate without its SCT list.
func (l *testLog) sign(tbs []byte, issuer *x509.Certificate, at time.Time) []byte {
	hash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	signed := binary.BigEndian.AppendUint64([]byte{0, 0}, uint64(at.UnixMilli()))
	signed = append(append(signed, 0, 1), hash[:]...)
	signed = append(append24(signed, tbs), 0, 0)
	sum := sha256.Sum256(signed)
	sig, _ := ecdsa.SignASN1(rand.Reader, l.key, sum[:])
	out := append([]byte{0}, l.log.ID...)
	out = binary.BigEndian.AppendUint64(out, uint64(at.UnixMilli()))
	out = append(out, 0, 0, 4, 3)
	return append(binary.BigEndian.AppendUint16(out, uint16(len(sig))), sig...)
}

// logged issues a certificate with a timestamp of every log.
func logged(ca *testpki.Pair, days int, at time.Time, logs ...*testLog) *x509.Certificate {
	key := testpki.NewKey(testpki.P256)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "example.com"}, DNSNames: []string{"example.com"}}
	testpki.Valid(now.Add(-10*testpki.Day), days)(tmpl)
	make := func() *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key)
		if err != nil {
			panic(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	pre := make()
	var list []byte
	for _, l := range logs {
		s := l.sign(pre.RawTBSCertificate, ca.Cert, at)
		list = append(binary.BigEndian.AppendUint16(list, uint16(len(s))), s...)
	}
	list = append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...)
	value, _ := asn1.Marshal(list)
	tmpl.ExtraExtensions = []pkix.Extension{{Id: oidSCTList, Value: value}}
	return make()
}

func TestPolicy(t *testing.T) {
	ca := testpki.Root("CA", testpki.P384)
	at := now.Add(-10 * testpki.Day)
	a, a2, b, c := newLog("A1", "A", "usable"), newLog("A2", "A", "usable"), newLog("B1", "B", "usable"), newLog("C1", "C", "readonly")
	old, late, odd := newLog("Old", "D", "retired"), newLog("Late", "E", "retired"), newLog("Unlisted", "F", "usable")
	old.log.Chrome.Since, old.log.Apple.Since = now, now // retired after the timestamp
	rejected := newLog("Rejected", "G", "rejected")
	logs := []data.Log{a.log, a2.log, b.log, c.log, old.log, late.log, rejected.log}
	for name, tc := range map[string]struct {
		days int
		logs []*testLog
		want string // "" is fine
	}{
		"two operators":          {90, []*testLog{a, b}, ""},
		"both on static-ct logs": {180, []*testLog{a, c}, ""},
		"one operator":           {90, []*testLog{a, a2}, "one log operator"},
		"one":                    {90, []*testLog{a}, "1 valid timestamp(s), 2 needed"},
		"none":                   {90, nil, "no timestamp"},
		"181 days, two":          {181, []*testLog{a, b}, "2 valid timestamp(s), 3 needed"},
		"181 days, three":        {181, []*testLog{a, a2, b}, ""},
		"retired since":          {90, []*testLog{a, old}, ""},
		"retired before":         {90, []*testLog{a, late}, "1 valid"},
		"only retired":           {90, []*testLog{old, late}, "1 valid"},
		"log nobody knows":       {90, []*testLog{a, odd}, "1 valid"},
		"rejected log":           {90, []*testLog{a, rejected}, "1 valid"},
		"the same log twice":     {90, []*testLog{a, a}, "1 valid"},
	} {
		cert := logged(ca, tc.days, at, tc.logs...)
		list, err := Collect(cert, ca.Cert, nil, logs)
		if err != nil {
			t.Fatal(name, err)
		}
		for _, s := range list {
			if s.Err != nil {
				t.Errorf("%s: %v", name, s.Err)
			}
		}
		chrome, apple := Check(cert, list, now)
		if (chrome == "") != (tc.want == "") || !strings.Contains(string(chrome), tc.want) || chrome != apple {
			t.Errorf("%s: Chrome %q, Apple %q, want %q", name, chrome, apple, tc.want)
		}
	}
}

func TestForgedTimestamp(t *testing.T) {
	ca := testpki.Root("CA", testpki.P384)
	a, b := newLog("A", "A", "usable"), newLog("B", "B", "usable")
	good := b.log
	b.log.ID = good.ID
	b.key = testpki.NewKey(testpki.P256).(*ecdsa.PrivateKey) // signs with another key
	cert := logged(ca, 90, now, a, b)
	list, _ := Collect(cert, ca.Cert, nil, []data.Log{a.log, good})
	if list[1].Err == nil {
		t.Error("a forged timestamp was accepted")
	}
	if chrome, _ := Check(cert, list, now); !strings.HasPrefix(string(chrome), "1 valid") {
		t.Errorf("%q", chrome)
	}
}

func TestEarliest(t *testing.T) {
	ca := testpki.Root("CA", testpki.P384)
	at := now.Add(-3 * testpki.Day)
	if got := Earliest(logged(ca, 90, at, newLog("A", "A", "usable"))); !got.Equal(at) {
		t.Errorf("%s", got)
	}
	plain := ca.Leaf([]string{"example.com"}).Cert
	if got := Earliest(plain); !got.Equal(plain.NotBefore) {
		t.Errorf("%s", got)
	}
}

func FuzzParseList(f *testing.F) {
	f.Add([]byte{0, 0})
	f.Add([]byte{0, 3, 0, 1, 0})
	raw, _ := os.ReadFile("testdata/github.com.pem")
	if chain, err := certfile.Certificates(raw); err == nil {
		for _, e := range chain[0].Extensions {
			if e.Id.Equal(oidSCTList) {
				f.Add(e.Value[2:])
			}
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if list, err := ParseList(b); err == nil && len(b) == 0 {
			t.Errorf("empty input gave %v", list)
		}
	})
}
