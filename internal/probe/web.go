package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/netguard"
)

const (
	maxHops  = 10
	maxBytes = 64 << 10
)

// secure follows https://host/ on the connection that is already open, and
// twice more on a new one if that got lost.
func (s *session) secure(ctx context.Context, web *facts.Web, c *tls.Conn, again bool) {
	start := "https://" + s.hostPort("https", s.target.Port) + "/"
	c.SetDeadline(s.until(ctx))
	if s.glance { // where the page leads was seen at the first address
		web.Secure = []facts.Hop{s.get(ctx, start, c)}
		return
	}
	web.Secure = s.follow(ctx, start, c)
	for range 2 {
		if h := web.Secure[0]; !again || h.Err == "" || h.NotHTTP || ctx.Err() != nil {
			return
		}
		web.Secure = s.follow(ctx, start, nil)
	}
}

// plain follows http://host/. Port 80 only means something for port 443.
func (s *session) plain(ctx context.Context, web *facts.Web) {
	if s.target.Port != 443 && s.PlainPort == 80 {
		web.Note = i18n.T("the HTTPS port is not 443, so there is no port 80 to redirect from")
		return
	}
	hops := s.follow(ctx, "http://"+s.hostPort("http", s.PlainPort)+"/", nil)
	web.PlainState = facts.Yes
	if hops[0].Err != "" {
		web.PlainState = facts.Unknown
		web.Note = hops[0].Err
		if hops[0].Err == i18n.T(refused) || hops[0].Err == i18n.T(timedOut) {
			web.PlainState = facts.No // nothing there: nothing to redirect
		}
	}
	web.Plain = hops
}

// follow walks a redirect chain. first is an open connection for the first
// request, or nil.
func (s *session) follow(ctx context.Context, start string, first net.Conn) []facts.Hop {
	var hops []facts.Hop
	seen := map[string]bool{}
	next := start
	for len(hops) < maxHops && next != "" && !seen[next] {
		seen[next] = true
		hop := s.get(ctx, next, first)
		first = nil
		hops = append(hops, hop)
		if hop.Err != "" {
			break
		}
		next = hop.Location
	}
	return hops
}

func (s *session) get(ctx context.Context, raw string, c net.Conn) facts.Hop {
	hop := facts.Hop{URL: raw}
	u, err := url.Parse(raw)
	if err != nil {
		hop.Err = i18n.T("the redirect is not a valid address")
		return hop
	}
	if c == nil {
		if c, err = s.open(ctx, u); err != nil {
			hop.Err, hop.NoConn = because(ctx, err, dialError), true
			return hop
		}
	}
	defer c.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		hop.Err = i18n.T("the redirect is not a valid address")
		return hop
	}
	req.Header.Set("User-Agent", s.UserAgent)
	req.Header.Set("Accept", "text/html,*/*;q=0.8")
	req.Close = true
	if err := req.Write(c); err != nil {
		hop.Err = because(ctx, err, webError)
		return hop
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(c, maxBytes)), req)
	if err != nil {
		hop.Err, hop.NotHTTP = because(ctx, err, webError), malformed(err)
		return hop
	}
	resp.Body.Close()
	hop.Status = resp.StatusCode
	hop.HSTS = resp.Header.Values("Strict-Transport-Security")
	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if to, err := u.Parse(loc); err == nil {
			to.User, to.Fragment = nil, ""
			if to.Path == "" {
				to.Path = "/"
			}
			hop.Location = to.String()
		}
	}
	return hop
}

// open connects for a request. The endpoint's own address was already looked
// up; any other host a redirect leads to must be public, unless the endpoint
// itself is on a private network.
func (s *session) open(ctx context.Context, u *url.URL) (net.Conn, error) {
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New(i18n.T("the redirect does not lead to a website"))
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	host := strings.ToLower(u.Hostname())
	var c net.Conn
	var err error
	if host == s.target.Host {
		var ap netip.AddrPort
		if ap, err = netip.ParseAddrPort(net.JoinHostPort(s.addr.String(), port)); err == nil {
			c, err = s.dial(ctx, ap.Addr(), int(ap.Port()), true)
		}
	} else {
		d := &net.Dialer{Timeout: s.Timeout}
		if netguard.Public(s.addr) {
			d = netguard.Dialer(s.Timeout)
		}
		c, err = d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	if err != nil {
		return nil, err
	}
	c.SetDeadline(s.until(ctx))
	if u.Scheme == "http" {
		return c, nil
	}
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: allSuites, NextProtos: []string{"http/1.1"}}
	if _, err := netip.ParseAddr(host); err != nil {
		cfg.ServerName = host
	}
	tc := tls.Client(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, errors.New(i18n.Tf("TLS failed: %s", tlsError(err)))
	}
	return tc, nil
}

func malformed(err error) bool { return strings.Contains(err.Error(), "malformed HTTP") }

func webError(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return i18n.T("no HTTP answer in time")
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || isReset(err) {
		return i18n.T("the server closed the connection without an HTTP answer")
	}
	if malformed(err) {
		return i18n.T("the answer is not HTTP")
	}
	return tlsError(err)
}
