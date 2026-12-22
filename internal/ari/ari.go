// Package ari asks the CA when a certificate should be renewed (ACME Renewal
// Information, RFC 9773). A CA that must revoke moves the window into the
// past, so this shows trouble before the revocation does.
package ari

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/netguard"
)

// services are the renewalInfo addresses from the CAs' own ACME directories
// (read on 22 December 2026), by organization of the issuer.
var services = []struct{ org, url string }{
	{"Let's Encrypt", "https://acme-v02.api.letsencrypt.org/acme/renewal-info"},
	{"Google Trust Services", "https://dv.acme-v02.api.pki.goog/renewal-info"},
	{"ZeroSSL", "https://ari.trust-provider.com/renewalInfo"},
	{"Sectigo Limited", "https://ari.sectigo.com/renewalInfo"},
}

// Getter downloads a file.
type Getter func(ctx context.Context, url string, limit int64) ([]byte, error)

// ID is the certificate's name in the protocol: key identifier and serial.
func ID(c *x509.Certificate) string {
	serial := c.SerialNumber.Bytes()
	if len(serial) == 0 || serial[0]&0x80 != 0 {
		serial = append([]byte{0}, serial...)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(c.AuthorityKeyId) + "." + enc.EncodeToString(serial)
}

// Service returns the address to ask for a certificate, or "".
func Service(c *x509.Certificate) string {
	for _, s := range services {
		if slices.ContainsFunc(c.Issuer.Organization, func(o string) bool { return strings.EqualFold(o, s.org) }) {
			return s.url
		}
	}
	return ""
}

// Check asks for the renewal window of c.
func Check(ctx context.Context, get Getter, c *x509.Certificate) facts.Window {
	base := Service(c)
	if base == "" || len(c.AuthorityKeyId) == 0 {
		return facts.Window{Note: i18n.T("the CA publishes no renewal window")}
	}
	raw, err := get(ctx, base+"/"+ID(c), 64<<10)
	if err != nil {
		var st *netguard.StatusError
		if errors.As(err, &st) && st.Code == 404 {
			// Issued without ACME: the CA has nothing to say about it.
			return facts.Window{Note: i18n.T("the CA has no renewal window for this certificate")}
		}
		return facts.Window{State: facts.Unknown, Note: err.Error()}
	}
	var ans struct {
		SuggestedWindow struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
		ExplanationURL string `json:"explanationURL"`
	}
	if err := json.Unmarshal(raw, &ans); err != nil {
		return facts.Window{State: facts.Unknown, Note: i18n.T("the CA's answer could not be read")}
	}
	w := ans.SuggestedWindow
	if w.Start.IsZero() || !w.End.After(w.Start) {
		return facts.Window{State: facts.Unknown, Note: i18n.Tf("the CA sent no usable window (%s – %s)", w.Start, w.End)}
	}
	return facts.Window{State: facts.Yes, Start: w.Start, End: w.End, ExplanationURL: ans.ExplanationURL}
}
