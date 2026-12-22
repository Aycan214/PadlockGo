package ari

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/netguard"
)

// The example of RFC 9773, section 4.1.
func TestID(t *testing.T) {
	key, _ := hex.DecodeString(strings.ReplaceAll("69:88:5B:6B:87:46:40:41:E1:B3:7B:84:7B:A0:AE:2C:DE:01:C8:D4", ":", ""))
	c := &x509.Certificate{AuthorityKeyId: key, SerialNumber: big.NewInt(0x87654321)}
	if got := ID(c); got != "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" {
		t.Error(got)
	}
}

func TestCheck(t *testing.T) {
	cert := func(org string) *x509.Certificate {
		return &x509.Certificate{Issuer: pkix.Name{Organization: []string{org}}, AuthorityKeyId: []byte{1}, SerialNumber: big.NewInt(5)}
	}
	for name, tc := range map[string]struct {
		org, body string
		err       error
		want      facts.State
	}{
		"window":        {"Let's Encrypt", `{"suggestedWindow":{"start":"2027-01-01T00:00:00Z","end":"2027-01-03T00:00:00Z"},"explanationURL":"https://ca.example/x"}`, nil, facts.Yes},
		"other CA":      {"Unknown CA", "", nil, facts.NotAsked},
		"not from ACME": {"Sectigo Limited", "", &netguard.StatusError{Code: 404}, facts.NotAsked},
		"service down":  {"Let's Encrypt", "", errors.New("HTTP 503"), facts.Unknown},
		"junk":          {"Let's Encrypt", "<html>", nil, facts.Unknown},
		"backwards":     {"Let's Encrypt", `{"suggestedWindow":{"start":"2027-01-03T00:00:00Z","end":"2027-01-01T00:00:00Z"}}`, nil, facts.Unknown},
	} {
		w := Check(context.Background(), func(_ context.Context, url string, _ int64) ([]byte, error) {
			if !strings.HasSuffix(url, "/AQ.BQ") {
				t.Errorf("%s: asked for %s", name, url)
			}
			return []byte(tc.body), tc.err
		}, cert(tc.org))
		if w.State != tc.want || w.State != facts.Yes && w.Note == "" {
			t.Errorf("%s: %+v", name, w)
		}
	}
}
