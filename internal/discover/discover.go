// Package discover finds the hosts of a domain in Certificate Transparency.
// It guesses nothing: every public certificate is in the logs, so the logs
// name the hosts.
package discover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
)

// Source is one service that was asked.
type Source struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, failed, or not used
	Names  int    `json:"names"`
	Note   string `json:"note,omitempty"`
}

// Result is what the logs know about a domain.
type Result struct {
	Hosts []string // under the domain, sorted
	// Wildcards are names like *.example.com: hosts below them don't show up.
	Wildcards []string
	// Outside are names of other domains on the same certificates.
	Outside []string
	Issued  []facts.Issued
	Sources []Source
}

// OK reports whether any service answered.
func (r *Result) OK() bool {
	return slices.ContainsFunc(r.Sources, func(s Source) bool { return s.Status == "ok" })
}

// Client asks the services.
type Client struct {
	HTTP      *http.Client
	UserAgent string
	// Token is a Cert Spotter API key.
	Token string
	// CrtSh and CertSpotter are the addresses, changed in tests.
	CrtSh, CertSpotter string
	// Pause is before the second try, Patience how long crt.sh may be silent
	// before Cert Spotter is asked too.
	Pause, Patience time.Duration
}

// New returns a client that reads the token from the environment.
func New(userAgent string) *Client {
	return &Client{
		HTTP: &http.Client{Timeout: 45 * time.Second}, UserAgent: userAgent, Token: os.Getenv("PADLOCKGO_CERTSPOTTER_TOKEN"),
		CrtSh: "https://crt.sh/", CertSpotter: "https://api.certspotter.com/v1/issuances", Pause: 5 * time.Second, Patience: 10 * time.Second,
	}
}

const (
	maxAnswer   = 50 << 20
	crtSh       = "crt.sh"
	certSpotter = "Cert Spotter"
)

// answer is what one service said.
type answer struct {
	name string
	list []facts.Issued
	err  error
}

var freeQuota = i18n.N("the free quota is for personal use and evaluation; set PADLOCKGO_CERTSPOTTER_TOKEN for regular use")

// Domain asks for domain: Cert Spotter if there is a key for it, else crt.sh.
// crt.sh is free for everyone and often overloaded, so if it fails or stays
// silent, Cert Spotter's free quota is asked as well and the first good answer
// counts.
func (c *Client) Domain(ctx context.Context, domain string, now time.Time) *Result {
	r := &Result{}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	answers := make(chan answer, 3)
	ask := func(name string, wait time.Duration, f func(context.Context, string) ([]facts.Issued, error)) {
		go func() {
			select {
			case <-time.After(wait):
				list, err := f(ctx, domain)
				answers <- answer{name, list, err}
			case <-ctx.Done():
				answers <- answer{name, nil, ctx.Err()}
			}
		}()
	}
	add := func(a answer) bool {
		s := Source{Name: a.name, Status: "ok"}
		if a.err != nil {
			s.Status, s.Note = "failed", c.mask(a.err.Error())
		} else {
			r.Issued = a.list
			r.names(domain)
			s.Names = len(r.Hosts)
			if a.name == certSpotter && c.Token == "" {
				s.Note = i18n.T(freeQuota)
			}
		}
		i := slices.IndexFunc(r.Sources, func(o Source) bool { return o.Name == a.name })
		if i < 0 {
			r.Sources = append(r.Sources, s)
		} else {
			r.Sources[i] = s // the second try
		}
		return a.err == nil
	}

	if c.Token != "" {
		ask(certSpotter, 0, c.certSpotter)
		if add(<-answers) {
			return r
		}
	}
	ask(crtSh, 0, c.crtSh)
	second := c.Token != "" // whether Cert Spotter was asked
	silent := time.After(c.Patience)
	for open, tries := 1, 1; open > 0; {
		select {
		case a := <-answers:
			open--
			if add(a) {
				if a.name == certSpotter && open > 0 {
					add(answer{crtSh, nil, fmt.Errorf(i18n.T("no answer within %s, so Cert Spotter was asked"), c.Patience)})
				}
				return r
			}
			if ctx.Err() != nil {
				return r
			}
			if !second {
				second = true
				open++
				ask(certSpotter, 0, c.certSpotter)
			} else if open == 0 && tries == 1 {
				tries++
				open++
				ask(crtSh, c.Pause, c.crtSh)
			}
		case <-silent:
			if !second {
				second = true
				open++
				ask(certSpotter, 0, c.certSpotter)
			}
		}
	}
	return r
}

// mask keeps the key out of error messages.
func (c *Client) mask(s string) string {
	if c.Token != "" {
		s = strings.ReplaceAll(s, c.Token, "***")
	}
	return s
}

func (c *Client) get(ctx context.Context, u string, auth bool) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Accept", "application/json")
	if auth && c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			if ue.Timeout() {
				return nil, nil, errors.New(i18n.T("no answer in time"))
			}
			err = ue.Err
		}
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, resp.Header, errors.New(i18n.T("it limits the number of requests (HTTP 429)"))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.Header, fmt.Errorf(i18n.T("it answered HTTP %d"), resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err == nil && len(b) > maxAnswer {
		err = errors.New(i18n.T("the answer is too large"))
	}
	return b, resp.Header, err
}

// crtSh asks for certificates that have not expired. Expired ones only name
// hosts that are gone or have a newer certificate.
func (c *Client) crtSh(ctx context.Context, domain string) ([]facts.Issued, error) {
	raw, _, err := c.get(ctx, c.CrtSh+"?"+url.Values{"q": {domain}, "output": {"json"}, "exclude": {"expired"}, "deduplicate": {"Y"}}.Encode(), false)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		Issuer    string `json:"issuer_name"`
		Common    string `json:"common_name"`
		Names     string `json:"name_value"`
		NotBefore string `json:"not_before"`
		NotAfter  string `json:"not_after"`
		Serial    string `json:"serial_number"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, errors.New(i18n.T("its answer could not be read"))
	}
	var out []facts.Issued
	for _, r := range rows {
		i := facts.Issued{Names: strings.Fields(r.Names), Issuer: r.Issuer, Serial: strings.ToLower(r.Serial)}
		i.NotBefore, _ = time.Parse("2006-01-02T15:04:05", r.NotBefore)
		i.NotAfter, _ = time.Parse("2006-01-02T15:04:05", r.NotAfter)
		if r.Common != "" && !slices.Contains(i.Names, r.Common) {
			i.Names = append(i.Names, r.Common)
		}
		out = append(out, i)
	}
	return out, nil
}

func (c *Client) certSpotter(ctx context.Context, domain string) ([]facts.Issued, error) {
	var out []facts.Issued
	after := ""
	for range 50 { // pages
		q := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names", "issuer"}}
		if after != "" {
			q.Set("after", after)
		}
		raw, _, err := c.get(ctx, c.CertSpotter+"?"+q.Encode(), true)
		if err != nil {
			if len(out) > 0 {
				return nil, fmt.Errorf(i18n.T("it stopped after %d certificates: %w"), len(out), err)
			}
			return nil, err
		}
		var rows []struct {
			ID     string   `json:"id"`
			Names  []string `json:"dns_names"`
			Issuer struct {
				Name string `json:"name"`
			} `json:"issuer"`
			NotBefore time.Time `json:"not_before"`
			NotAfter  time.Time `json:"not_after"`
			SHA256    string    `json:"cert_sha256"`
			Revoked   *bool     `json:"revoked"`
		}
		if err := json.Unmarshal(raw, &rows); err != nil {
			return nil, errors.New(i18n.T("its answer could not be read"))
		}
		if len(rows) == 0 {
			return out, nil
		}
		for _, r := range rows {
			if r.Revoked != nil && *r.Revoked {
				continue
			}
			out = append(out, facts.Issued{Names: r.Names, Issuer: r.Issuer.Name, NotBefore: r.NotBefore, NotAfter: r.NotAfter, SHA256: strings.ToLower(r.SHA256)})
		}
		after = rows[len(rows)-1].ID
	}
	return out, nil
}

// names sorts the names of the certificates.
func (r *Result) names(domain string) {
	hosts, wild, outside := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, i := range r.Issued {
		for _, n := range i.Names {
			n = strings.ToLower(strings.TrimSuffix(n, "."))
			base, isWild := strings.CutPrefix(n, "*.")
			switch h, ok := Host(base); {
			case !ok:
			case !Under(h, domain):
				outside[h] = true
			case isWild:
				wild[n] = true
				if h != domain {
					hosts[h] = true // *.shop.example.com: shop.example.com may exist
				}
			default:
				hosts[h] = true
			}
		}
	}
	sorted := func(m map[string]bool) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	r.Hosts, r.Wildcards, r.Outside = sorted(hosts), sorted(wild), sorted(outside)
}

// Under reports whether host is domain or below it.
func Under(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// Host checks a DNS name and turns it into ASCII ("müller.de" becomes
// "xn--mller-kva.de"). It refuses anything that is not a plain host name:
// certificates may carry mail addresses and other text.
func Host(name string) (string, bool) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil {
		// Lookup refuses "_" and some old names that do exist in DNS.
		if ascii = name; strings.ContainsFunc(name, func(r rune) bool { return r >= 0x80 }) {
			return "", false
		}
	}
	if len(ascii) > 253 || !strings.Contains(ascii, ".") {
		return "", false
	}
	for label := range strings.SplitSeq(ascii, ".") {
		if label == "" || len(label) > 63 || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return "", false
		}
	}
	return ascii, true
}
