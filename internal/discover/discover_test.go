package discover

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const crtshBody = `[
 {"issuer_name":"C=US, O=Let's Encrypt, CN=R12","common_name":"example.com","name_value":"example.com\nwww.example.com\n*.shop.example.com","not_before":"2026-12-01T00:00:00","not_after":"2027-03-01T00:00:00","serial_number":"0AFF"},
 {"issuer_name":"CN=X","common_name":"Mail.Example.com","name_value":"admin@example.com\nmail.example.com\nexample.org\nnotexample.com","not_before":"2026-11-01T00:00:00","not_after":"2027-02-01T00:00:00","serial_number":"01"}]`

func client(crtsh, spotter http.HandlerFunc) (*Client, func()) {
	a, b := httptest.NewServer(crtsh), httptest.NewServer(spotter)
	c := New("test")
	c.Token, c.CrtSh, c.CertSpotter, c.Pause, c.Patience = "", a.URL+"/", b.URL+"/v1", time.Millisecond, 5*time.Second
	return c, func() { a.Close(); b.Close() }
}

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

func TestCrtSh(t *testing.T) {
	c, done := client(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Get("q") != "example.com" || q.Get("exclude") != "expired" {
			t.Errorf("asked %s", r.URL)
		}
		fmt.Fprint(w, crtshBody)
	}, status(500))
	defer done()
	r := c.Domain(context.Background(), "example.com", time.Now())
	if !r.OK() || !slices.Equal(r.Hosts, []string{"example.com", "mail.example.com", "shop.example.com", "www.example.com"}) ||
		!slices.Equal(r.Wildcards, []string{"*.shop.example.com"}) || !slices.Equal(r.Outside, []string{"example.org", "notexample.com"}) {
		t.Errorf("%+v", r)
	}
	if len(r.Issued) != 2 || r.Issued[0].NotAfter.Year() != 2027 || r.Issued[0].Serial != "0aff" {
		t.Errorf("%+v", r.Issued)
	}
	if len(r.Sources) != 1 || r.Sources[0].Names != 4 {
		t.Errorf("%+v", r.Sources)
	}
}

func spotterPages(t *testing.T, token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("the key was not sent")
		}
		switch r.URL.Query().Get("after") {
		case "":
			fmt.Fprint(w, `[{"id":"1","dns_names":["a.example.com"],"not_before":"2026-12-01T00:00:00Z","not_after":"2027-03-01T00:00:00Z","revoked":false,"issuer":{"name":"CN=R12"}}]`)
		case "1":
			fmt.Fprint(w, `[{"id":"2","dns_names":["b.example.com"],"not_before":"2026-12-01T00:00:00Z","not_after":"2027-03-01T00:00:00Z"},{"id":"3","dns_names":["revoked.example.com"],"revoked":true}]`)
		default:
			fmt.Fprint(w, `[]`)
		}
	}
}

func TestSecondService(t *testing.T) {
	c, done := client(status(502), spotterPages(t, ""))
	defer done()
	r := c.Domain(context.Background(), "example.com", time.Now())
	if !r.OK() || !slices.Equal(r.Hosts, []string{"a.example.com", "b.example.com"}) || len(r.Sources) != 2 || r.Sources[0].Status != "failed" || !strings.Contains(r.Sources[0].Note, "502") {
		t.Errorf("%+v", r)
	}
}

// crt.sh often accepts the question and never answers.
func TestSilentService(t *testing.T) {
	hold := make(chan struct{})
	c, done := client(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	}, spotterPages(t, ""))
	defer done()
	defer close(hold)
	c.Patience = 50 * time.Millisecond
	start := time.Now()
	r := c.Domain(context.Background(), "example.com", time.Now())
	if !r.OK() || len(r.Hosts) != 2 || time.Since(start) > 5*time.Second {
		t.Errorf("%s %+v", time.Since(start), r)
	}
	if len(r.Sources) != 2 || r.Sources[1].Status != "failed" || !strings.Contains(r.Sources[1].Note, "no answer within") {
		t.Errorf("%+v", r.Sources)
	}
}

// crt.sh gets a second chance when the other service fails too.
func TestSecondTry(t *testing.T) {
	n := 0
	c, done := client(func(w http.ResponseWriter, _ *http.Request) {
		if n++; n == 1 {
			w.WriteHeader(502)
			return
		}
		fmt.Fprint(w, crtshBody)
	}, status(429))
	defer done()
	if r := c.Domain(context.Background(), "example.com", time.Now()); !r.OK() || len(r.Sources) != 2 || r.Sources[0].Status != "ok" {
		t.Errorf("%+v", r.Sources)
	}
}

func TestInterrupted(t *testing.T) {
	c, done := client(status(502), status(502))
	defer done()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := c.Domain(ctx, "example.com", time.Now()); r.OK() {
		t.Errorf("%+v", r.Sources)
	}
}

func TestKeyComesFirst(t *testing.T) {
	c, done := client(func(http.ResponseWriter, *http.Request) { t.Error("crt.sh was asked") }, spotterPages(t, "secret-key"))
	defer done()
	c.Token = "secret-key"
	if r := c.Domain(context.Background(), "example.com", time.Now()); len(r.Hosts) != 2 || len(r.Sources) != 1 {
		t.Errorf("%+v", r)
	}
}

// Every way to fail has to show as a failure, never as a domain without hosts.
func TestFailures(t *testing.T) {
	html := func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") }
	half := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") != "" {
			w.WriteHeader(429)
			return
		}
		fmt.Fprint(w, `[{"id":"1","dns_names":["a.example.com"]}]`)
	}
	for name, h := range map[string][2]http.HandlerFunc{"down": {status(503), status(429)}, "junk": {html, html}, "stops halfway": {status(404), half}} {
		c, done := client(h[0], h[1])
		r := c.Domain(context.Background(), "example.com", time.Now())
		if r.OK() || len(r.Sources) != 2 || r.Sources[0].Note == "" || r.Sources[1].Note == "" {
			t.Errorf("%s: %+v", name, r)
		}
		done()
	}
}

func TestKeyIsNeverShown(t *testing.T) {
	c := New("test")
	c.Token, c.Pause = "secret-key", 0
	c.CertSpotter, c.CrtSh = "http://secret-key.invalid/", "http://127.0.0.1:1/"
	for _, s := range c.Domain(context.Background(), "example.com", time.Now()).Sources {
		if strings.Contains(s.Note, "secret-key") {
			t.Error(s.Note)
		}
	}
}

func TestHost(t *testing.T) {
	for in, want := range map[string]string{
		"WWW.Example.com.": "www.example.com", "müller.de": "xn--mller-kva.de", "_dmarc.example.com": "_dmarc.example.com", "a--b.example.com": "a--b.example.com",
		"admin@example.com": "", "localhost": "", "a..b": "", "exa mple.com": "", "-": "", "example.com/x": "", strings.Repeat("a", 64) + ".com": "",
	} {
		if got, ok := Host(in); got != want || ok != (want != "") {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
}
