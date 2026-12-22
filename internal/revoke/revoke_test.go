package revoke

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/testpki"
)

var now = testpki.Now

func TestCheck(t *testing.T) {
	ca, other := testpki.Root("CA", testpki.P384), testpki.Root("Other", testpki.P384)
	at := func(url string) testpki.Option {
		return func(c *x509.Certificate) { c.CRLDistributionPoints = []string{url} }
	}
	crl := func(by *testpki.Pair, next time.Time, reason int, revoked ...*testpki.Pair) []byte {
		l := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-testpki.Day), NextUpdate: next}
		for _, c := range revoked {
			l.RevokedCertificateEntries = append(l.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: c.Cert.SerialNumber, RevocationTime: now.Add(-time.Hour), ReasonCode: reason})
		}
		der, err := x509.CreateRevocationList(rand.Reader, l, by.Cert, by.Key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	week := now.Add(7 * testpki.Day)
	files := map[string][]byte{}
	calls := map[string]int{}
	c := &Checker{Get: func(_ context.Context, url string, _ int64) ([]byte, error) {
		calls[url]++
		if files[url] == nil {
			return nil, errors.New("HTTP 404")
		}
		return files[url], nil
	}}
	leaf := func(url string) *testpki.Pair { return ca.Leaf([]string{"example.com"}, at(url)) }
	stolen, held, fine := leaf("http://ca/1"), leaf("http://ca/removed"), leaf("http://ca/1")
	files["http://ca/1"] = crl(ca, week, 1, stolen)
	files["http://ca/removed"] = crl(ca, week, 8, held)
	files["http://ca/old"] = crl(ca, now.Add(-time.Hour), 0)
	files["http://ca/forged"] = crl(other, week, 0)
	files["http://ca/junk"] = []byte("<html>")
	for name, tc := range map[string]struct {
		cert, issuer *testpki.Pair
		want         facts.State
	}{
		"revoked":              {stolen, ca, facts.Yes},
		"not on the list":      {fine, ca, facts.No},
		"taken off the list":   {held, ca, facts.No},
		"out of date":          {leaf("http://ca/old"), ca, facts.Unknown},
		"signed by another CA": {leaf("http://ca/forged"), ca, facts.Unknown},
		"not a list":           {leaf("http://ca/junk"), ca, facts.Unknown},
		"not there":            {leaf("http://ca/missing"), ca, facts.Unknown},
		"names no list":        {ca.Leaf([]string{"example.com"}), ca, facts.NotAsked},
		"only LDAP":            {leaf("ldap://ca/1"), ca, facts.NotAsked},
	} {
		got := c.Check(context.Background(), tc.cert.Cert, tc.issuer.Cert, now)
		if got.State != tc.want || (got.State != facts.No && got.State != facts.Yes) && got.Note == "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := c.Check(context.Background(), stolen.Cert, ca.Cert, now); got.Reason != "key compromise" || !got.When.Equal(now.Add(-time.Hour)) {
		t.Errorf("%+v", got)
	}
	if got := c.Check(context.Background(), stolen.Cert, nil, now); got.State != facts.Unknown {
		t.Errorf("without the CA certificate: %+v", got)
	}
	if calls["http://ca/1"] != 1 {
		t.Errorf("the same list was downloaded %d times", calls["http://ca/1"])
	}
}
