package rules

import (
	"net/url"
	"slices"
	"strings"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/hsts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
)

const day180 = 180 * 86400

func hopHost(raw string) (scheme, host string) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", ""
	}
	return u.Scheme, strings.ToLower(u.Hostname())
}

// policyOf reads the HSTS policy a browser would keep for a host. Only a page
// that was reached without a certificate error counts.
func (h *Host) policyOf() (hsts.Policy, bool) {
	if h.Web == nil || len(h.Web.Secure) == 0 || len(h.Web.Secure[0].HSTS) == 0 || len(h.Chains) == 0 {
		return hsts.Policy{}, false
	}
	p, err := hsts.Parse(h.Web.Secure[0].HSTS[0])
	return p, err == nil && p.MaxAge > 0
}

// parentPolicy finds a checked host above this one whose HSTS header covers
// it.
func (e *eval) parentPolicy() *Host {
	for _, p := range e.Hosts {
		if p == e.h || !p.Target.HTTP() || p.File != "" || !strings.HasSuffix(e.h.Target.Host, "."+p.Target.Host) {
			continue
		}
		if pol, ok := p.policyOf(); ok && pol.IncludeSubDomains {
			return p
		}
	}
	return nil
}

func (e *eval) web() {
	w := e.h.Web
	if w == nil {
		return
	}
	plainWorks := w.PlainState == facts.Yes && len(w.Plain) > 0 && w.Plain[0].Status > 0 && w.Plain[0].Status < 400
	if e.h.TLS == nil {
		if !plainWorks || e.h.Target.Port != 443 || e.h.Unanswered() {
			return
		}
		text := i18n.Tf("http://%s answers with status %d; on port 443: %s.", e.h.Target.Host, w.Plain[0].Status, i18n.T(e.h.Reason))
		if p := e.parentPolicy(); p != nil {
			e.add("https.hsts-breaks-subdomain", "", i18n.Tf("%s sends includeSubDomains.", p.Target.Host)+" "+text)
			return
		}
		f := e.add("https.missing", "", text)
		if slices.ContainsFunc(e.h.Servers, func(s facts.Server) bool { return s.Silent }) {
			f.Confidence = scanner.ConfidenceLikely
		}
		return
	}

	e.redirects(plainWorks)
	if len(w.Secure) == 0 || w.Secure[0].Err != "" || w.Secure[0].Status == 0 {
		return // no HTTP answer: listed as not checked
	}
	e.header(w.Secure[0])
}

func (e *eval) redirects(plainWorks bool) {
	w := e.h.Web
	if plainWorks {
		secure := false
		for _, h := range w.Plain {
			if s, _ := hopHost(h.URL); s == "https" {
				secure = true
			}
			// The next address counts even if it could not be opened.
			if s, _ := hopHost(h.Location); s == "https" {
				secure = true
			}
		}
		last := w.Plain[len(w.Plain)-1]
		if !secure {
			text := i18n.Tf("http://%s answers with status %d and no redirect.", e.h.Target.Host, last.Status)
			if len(w.Plain) > 1 || last.Location != "" {
				text = i18n.Tf("The redirects stay on HTTP and end at %s.", last.URL)
			}
			f := e.add("https.no-redirect", "", text)
			if last.Err != "" {
				f.Confidence = scanner.ConfidenceReview
			}
		} else if _, to := hopHost(w.Plain[0].Location); to != "" && to != e.h.Target.Host && len(w.Secure) > 0 && len(w.Secure[0].HSTS) > 0 {
			e.add("https.redirect-other-host", "", i18n.Tf("http://%s redirects to %s.", e.h.Target.Host, w.Plain[0].Location))
		}
	}
	for _, chain := range [][]facts.Hop{w.Secure, w.Plain} {
		for _, h := range chain {
			from, _ := hopHost(h.URL)
			to, _ := hopHost(h.Location)
			if from == "https" && to == "http" {
				e.add("https.insecure-hop", "", i18n.Tf("%s redirects to %s.", h.URL, h.Location))
				return
			}
		}
	}
}

func (e *eval) header(first facts.Hop) {
	// A certificate error makes browsers ignore the header; the error is
	// reported already.
	for _, f := range e.out {
		if f.Severity >= high && (f.Category == scanner.CategoryCert || f.Category == scanner.CategoryTrust) && f.RuleID != "trust.p256-ca" && f.RuleID != "trust.incomplete-chain" {
			return
		}
	}
	if len(first.HSTS) == 0 {
		if e.parentPolicy() != nil {
			return
		}
		f := e.add("https.hsts-missing", "", i18n.Tf("%s answers with status %d and no Strict-Transport-Security header.", first.URL, first.Status))
		if first.Status >= 400 {
			// An error page, or a firewall that turned PadlockGo away, may
			// not look like the real site.
			f.Confidence = scanner.ConfidenceReview
		}
		return
	}
	raw := first.HSTS[0]
	if len(first.HSTS) > 1 {
		if i := slices.IndexFunc(first.HSTS, func(h string) bool { return h != raw }); i > 0 {
			e.add("https.hsts-twice", "", i18n.Tf("Browsers use the first header, %q, and ignore %q.", raw, first.HSTS[i]))
		} else {
			e.add("https.hsts-twice", "", i18n.Tf("Both say %q, so nothing goes wrong today.", raw)).Severity = info
		}
	}
	p, err := hsts.Parse(raw)
	if err != nil {
		e.add("https.hsts-invalid", "", i18n.Tf("The server sends %q: %s.", raw, err))
		return
	}
	switch {
	case p.MaxAge == 0:
		f := e.add("https.hsts-short", "", i18n.T("max-age=0 tells browsers to forget the protection."))
		f.Severity = medium
	case p.MaxAge < day180:
		e.add("https.hsts-short", "", i18n.Tf("max-age is %d, which is %d day(s).", p.MaxAge, p.Days()))
	}
	if !p.Preload {
		return
	}
	var missing []string
	if p.MaxAge < 31536000 {
		missing = append(missing, i18n.T("max-age is below one year"))
	}
	if !p.IncludeSubDomains {
		missing = append(missing, i18n.T("includeSubDomains is missing"))
	}
	if w := e.h.Web; w.PlainState == facts.Yes && len(w.Plain) > 0 && w.Plain[0].Err == "" {
		if s, h := hopHost(w.Plain[0].Location); s != "https" || h != e.h.Target.Host {
			missing = append(missing, i18n.T("HTTP does not redirect to HTTPS on the same host"))
		}
	}
	if len(missing) > 0 {
		e.add("https.preload-not-eligible", "", i18n.Tf("Not met: %s.", strings.Join(missing, ", ")))
	}
}
