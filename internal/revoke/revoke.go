// Package revoke looks a certificate up in its CA's revocation list. There is
// no OCSP: the large CAs have switched it off.
package revoke

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Aycan214/certgate/internal/facts"
)

const maxList = 20 << 20

// Getter downloads a file.
type Getter func(ctx context.Context, url string, limit int64) ([]byte, error)

// Checker keeps the lists it downloaded: many certificates share one.
type Checker struct {
	Get   Getter
	mu    sync.Mutex
	lists map[string]*list
}

type list struct {
	once sync.Once
	crl  *x509.RevocationList
	err  error
}

var reasons = map[int]string{
	1: "key compromise", 2: "CA compromise", 3: "affiliation changed", 4: "superseded", 5: "cessation of operation",
	6: "certificate hold", 9: "privilege withdrawn", 10: "AA compromise",
}

// Check looks cert up. issuer may be nil; then the list can't be verified and
// the answer is unknown.
func (c *Checker) Check(ctx context.Context, cert, issuer *x509.Certificate, now time.Time) facts.Revocation {
	var urls []string
	for _, u := range cert.CRLDistributionPoints {
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			urls = append(urls, u)
		}
	}
	if len(urls) == 0 {
		return facts.Revocation{Note: "the certificate names no revocation list"}
	}
	if issuer == nil {
		return facts.Revocation{State: facts.Unknown, URL: urls[0], Note: "the CA certificate is missing, so its list can't be verified"}
	}
	r := facts.Revocation{State: facts.Unknown}
	for _, u := range urls {
		r.URL = u
		crl, err := c.list(ctx, u)
		if err != nil {
			r.Note = err.Error()
			continue
		}
		if err := crl.CheckSignatureFrom(issuer); err != nil {
			r.Note = "the list is not signed by the CA of this certificate"
			continue
		}
		for _, e := range crl.RevokedCertificateEntries {
			if e.SerialNumber.Cmp(cert.SerialNumber) == 0 && e.ReasonCode != 8 {
				return facts.Revocation{State: facts.Yes, When: e.RevocationTime, Reason: reasons[e.ReasonCode], URL: u}
			}
		}
		if !crl.NextUpdate.IsZero() && now.After(crl.NextUpdate) {
			r.Note = fmt.Sprintf("the CA's list is out of date since %s", crl.NextUpdate.Format("2 Jan 2006"))
			continue
		}
		return facts.Revocation{State: facts.No, URL: u}
	}
	return r
}

func (c *Checker) list(ctx context.Context, url string) (*x509.RevocationList, error) {
	c.mu.Lock()
	if c.lists == nil {
		c.lists = map[string]*list{}
	}
	l := c.lists[url]
	if l == nil {
		l = &list{}
		c.lists[url] = l
	}
	c.mu.Unlock()
	l.once.Do(func() {
		raw, err := c.Get(ctx, url, maxList)
		if err != nil {
			l.err = fmt.Errorf("the list could not be downloaded: %w", err)
			return
		}
		if b, _ := pem.Decode(raw); b != nil {
			raw = b.Bytes
		}
		if l.crl, err = x509.ParseRevocationList(raw); err != nil {
			l.err = fmt.Errorf("the list could not be read")
		}
	})
	return l.crl, l.err
}
