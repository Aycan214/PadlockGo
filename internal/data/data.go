// Package data holds what PadlockGo knows about the outside world: the root
// stores of the four browser vendors, the Certificate Transparency logs and
// which CAA name belongs to which CA. A copy is built in, so a CI job needs no
// download; "padlockgo update" stores a newer one in the user's cache folder.
package data

import (
	"bytes"
	"compress/gzip"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Store is a browser vendor's root store.
type Store string

const (
	Chrome    Store = "chrome"
	Mozilla   Store = "mozilla"
	Apple     Store = "apple"
	Microsoft Store = "microsoft"
)

// Stores lists them in display order.
var Stores = []Store{Chrome, Mozilla, Apple, Microsoft}

// Label is the name people know.
func (s Store) Label() string {
	switch s {
	case Chrome:
		return "Chrome"
	case Mozilla:
		return "Firefox"
	case Apple:
		return "Apple"
	}
	return "Microsoft"
}

// Entry is a root's place in one store.
type Entry struct {
	// IssuedUntil: the store rejects certificates that were issued later.
	IssuedUntil time.Time `json:"issued_until,omitzero"`
	// Names limits the root to these domains, e.g. "*.tr".
	Names []string `json:"names,omitempty"`
}

// Root is a CA certificate that at least one store trusts for websites.
type Root struct {
	DER    []byte          `json:"der"`
	Name   string          `json:"name"`
	Stores map[Store]Entry `json:"stores"`

	Cert *x509.Certificate `json:"-"`
}

// LogState is the state of a CT log in one vendor's list.
type LogState struct {
	State string    `json:"state"` // pending, qualified, usable, readonly, retired, rejected
	Since time.Time `json:"since,omitzero"`
}

// Log is a Certificate Transparency log.
type Log struct {
	ID       []byte   `json:"id"`
	Key      []byte   `json:"key"`
	Name     string   `json:"name"`
	Operator string   `json:"operator"`
	Tiled    bool     `json:"tiled,omitempty"` // static-ct-api, not RFC 6962
	Chrome   LogState `json:"chrome,omitzero"`
	Apple    LogState `json:"apple,omitzero"`
}

// Bundle is everything together.
type Bundle struct {
	Format  int       `json:"format"`
	BuiltAt time.Time `json:"built_at"`
	// LogListAt is the date of Chrome's list; Chrome itself ignores a list
	// that is older than 70 days.
	LogListAt time.Time `json:"log_list_at"`
	Roots     []Root    `json:"roots"`
	Logs      []Log     `json:"logs"`
	// CAA maps the key identifier (hex) of a CA to the names it accepts in
	// CAA records.
	CAA     map[string][]string `json:"caa"`
	Sources []string            `json:"sources"`

	// FromCache is set for a bundle that "padlockgo update" downloaded.
	FromCache bool `json:"-"`
}

const format = 1

//go:embed bundle.json.gz
var embedded []byte

//go:embed events.json
var eventsJSON []byte

// Event is a dated change that makes browsers reject certificates.
type Event struct {
	ID   string    `json:"id"`
	Rule string    `json:"rule"`
	Date time.Time `json:"date"`
	// Condition names what is affected: "ca-key-p256" is a chain with any
	// CA certificate on a P-256 key, "root-key-p256" only the root.
	Condition string  `json:"condition"`
	Stores    []Store `json:"stores"`
	// Clients are the programs people will see fail.
	Clients []string `json:"clients"`
	Sources []string `json:"sources"`
	// Secondary: the date comes from other CAs, not from the vendor's own text.
	Secondary bool `json:"secondary,omitempty"`
}

var loadEvents = sync.OnceValue(func() []Event {
	var list []Event
	if err := json.Unmarshal(eventsJSON, &list); err != nil {
		panic("events.json: " + err.Error()) // a test reads it too
	}
	return list
})

// Events lists the known dated changes.
func Events() []Event { return loadEvents() }

// CachePath is where an updated bundle is kept.
func CachePath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "padlockgo", "bundle.json.gz"), nil
}

// Load returns the newer of the built-in and the downloaded bundle.
func Load() (*Bundle, error) {
	b, err := Decode(embedded)
	if err != nil {
		return nil, fmt.Errorf("the built-in data is damaged: %w", err)
	}
	path, err := CachePath()
	if err != nil {
		return b, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return b, nil
	}
	if c, err := Decode(raw); err == nil && c.BuiltAt.After(b.BuiltAt) {
		c.FromCache = true
		return c, nil
	}
	return b, nil
}

// Embedded returns the built-in bundle.
func Embedded() (*Bundle, error) { return Decode(embedded) }

// Decode reads a bundle and refuses one that is obviously incomplete.
func Decode(raw []byte) (*Bundle, error) {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	plain, err := io.ReadAll(io.LimitReader(zr, 64<<20))
	if err != nil {
		return nil, err
	}
	var b Bundle
	if err := json.Unmarshal(plain, &b); err != nil {
		return nil, err
	}
	if b.Format != format {
		return nil, fmt.Errorf("the data has format %d, this version reads %d", b.Format, format)
	}
	for i := range b.Roots {
		if b.Roots[i].Cert, err = x509.ParseCertificate(b.Roots[i].DER); err != nil {
			return nil, fmt.Errorf("root %s: %w", b.Roots[i].Name, err)
		}
	}
	return &b, b.check()
}

// check protects against a half-empty download, which would make every
// website look untrusted.
func (b *Bundle) check() error {
	per := map[Store]int{}
	for _, r := range b.Roots {
		for s := range r.Stores {
			per[s]++
		}
	}
	for _, s := range Stores {
		if per[s] < 50 {
			return fmt.Errorf("only %d roots for %s", per[s], s.Label())
		}
	}
	usable := 0
	for _, l := range b.Logs {
		if l.Chrome.State == "usable" {
			usable++
		}
	}
	if usable < 5 {
		return fmt.Errorf("only %d usable CT logs", usable)
	}
	if len(b.CAA) < 500 {
		return fmt.Errorf("only %d CAs in the CAA table", len(b.CAA))
	}
	if b.BuiltAt.IsZero() || b.LogListAt.IsZero() {
		return errors.New("it has no date")
	}
	return nil
}

// Encode compresses a bundle.
func (b *Bundle) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.Write(plain)
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Pool holds the roots that a store trusts today without conditions. PadlockGo
// uses it for its own requests on machines without a certificate store, such as
// a minimal container.
func (b *Bundle) Pool(s Store) *x509.CertPool {
	p := x509.NewCertPool()
	for _, r := range b.Roots {
		if e, ok := r.Stores[s]; ok && e.IssuedUntil.IsZero() && len(e.Names) == 0 {
			p.AddCert(r.Cert)
		}
	}
	return p
}

// Age is how old the data is at now.
func (b *Bundle) Age(now time.Time) time.Duration { return max(0, now.Sub(b.BuiltAt)) }

// CAAFor returns the CAA names of the CA that signed cert, or nil when the CA
// is not known.
func (b *Bundle) CAAFor(cert *x509.Certificate) []string {
	if len(cert.AuthorityKeyId) == 0 {
		return nil
	}
	return b.CAA[strings.ToUpper(hex.EncodeToString(cert.AuthorityKeyId))]
}

// PublicCA reports whether the CA that signed cert is one that browsers know.
func (b *Bundle) PublicCA(cert *x509.Certificate) bool {
	if len(b.CAAFor(cert)) > 0 {
		return true
	}
	return slices.ContainsFunc(b.Roots, func(r Root) bool {
		return len(cert.AuthorityKeyId) > 0 && bytes.Equal(r.Cert.SubjectKeyId, cert.AuthorityKeyId)
	})
}
