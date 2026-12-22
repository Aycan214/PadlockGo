package probe

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

// hang keeps a connection open and silent until the test ends.
func hang(t *testing.T) func(net.Conn) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	return func(c net.Conn) { go func() { <-stop; c.Close() }() }
}

func slowGap(e *facts.Endpoint, what string) bool {
	return slices.ContainsFunc(e.Gaps, func(g facts.Gap) bool { return strings.Contains(g.What, what) && TooSlow(g.Reason) })
}

// However a server wastes time, it gets its budget and no more, and what was
// not finished is neither good nor bad.
func TestTimeLimitOfOneServer(t *testing.T) {
	hold := hang(t)
	page := func(http.ResponseWriter, *http.Request) {}
	_, healthy := website(t, config(host), page, nil)
	_, once := website(t, config(host), page, func(n int, c net.Conn) bool {
		if n > 1 {
			hold(c)
		}
		return n > 1
	})
	mute, port := listen(t, func(_ int, c net.Conn) bool { hold(c); return true })
	go mute.Accept()

	// stuck never connects to the addresses that contain part.
	stuck := func(p *Prober, part string) {
		p.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.Contains(addr, part) {
				<-ctx.Done()
				return nil, &net.OpError{Op: "dial", Err: ctx.Err()}
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
	}
	const budget = 1200 * time.Millisecond
	for name, tc := range map[string]struct {
		port    int
		timeout time.Duration
		addrs   []string
		set     func(*Prober)
		check   func(*facts.Endpoint) bool
	}{
		"answers once, then hangs": {once, 400 * time.Millisecond, nil, nil, func(e *facts.Endpoint) bool {
			return e.Status == facts.StatusOK && slowGap(e, "") && e.TLS.Versions[tlswire.TLS12] != facts.No
		}},
		"never answers": {port, 400 * time.Millisecond, nil, nil, func(e *facts.Endpoint) bool {
			return e.Status == facts.StatusUnreachable && strings.Contains(e.Reason, "never answers")
		}},
		"no answer before the limit": {port, 5 * time.Second, nil, nil, func(e *facts.Endpoint) bool {
			return e.Status == facts.StatusFailed && TooSlow(e.Reason)
		}},
		"another address": {healthy, 5 * time.Second, []string{"192.0.2.2"}, func(p *Prober) { stuck(p, "192.0.2.2") }, func(e *facts.Endpoint) bool {
			return e.Status == facts.StatusOK && len(e.Servers) == 1 && slowGap(e, "192.0.2.2")
		}},
		"port 80": {healthy, 5 * time.Second, nil, func(p *Prober) { stuck(p, ":1") }, func(e *facts.Endpoint) bool {
			return e.Status == facts.StatusOK && e.Web.PlainState == facts.Unknown && TooSlow(e.Web.Note)
		}},
	} {
		p := prober(tc.addrs...)
		p.Timeout, p.Budget = tc.timeout, budget
		if tc.set != nil {
			tc.set(p)
		}
		start := time.Now()
		e := p.Endpoint(context.Background(), target(tc.port))
		if d := time.Since(start); d > budget+500*time.Millisecond {
			t.Errorf("%s: took %s", name, d)
		}
		if !tc.check(e) {
			t.Errorf("%s: %s %q, servers %+v, gaps %v, web %+v", name, e.Status, e.Reason, e.Servers, e.Gaps, e.Web)
		}
	}
}

// Silence is not "no" the first time, and a server that is quick otherwise
// does not get the whole time limit for it.
func TestSilenceIsAskedAgain(t *testing.T) {
	hold := hang(t)
	for name, tc := range map[string]struct {
		silent func(version uint16, n int32) bool
		tls12  facts.State
	}{
		"one lost answer": {func(v uint16, n int32) bool { return v == tlswire.TLS12 && n == 1 }, facts.Yes},
		"always silent":   {func(v uint16, _ int32) bool { return v < tlswire.TLS13 }, facts.No},
	} {
		var raw atomic.Int32
		port := byVersion(t, func(v uint16, own bool, c net.Conn) bool {
			if own || !tc.silent(v, raw.Add(1)) {
				return false
			}
			hold(c)
			return true
		})
		p := prober()
		p.Timeout, p.Budget, p.patience = 30*time.Second, time.Minute, 200*time.Millisecond
		start := time.Now()
		e := p.Endpoint(context.Background(), target(port))
		if got := e.TLS.Versions[tlswire.TLS12]; got != tc.tls12 {
			t.Errorf("%s: TLS 1.2 %s, gaps %v", name, got, e.Gaps)
		}
		if d := time.Since(start); d > 15*time.Second {
			t.Errorf("%s: took %s", name, d)
		}
	}
}

// The first handshake decides about everything after it, so one lost answer
// there must not cost the page, nor make the server look slow.
func TestFirstAnswerIsLost(t *testing.T) {
	hold := hang(t)
	for _, lost := range []int{1, 2} {
		_, port := website(t, config(host), func(http.ResponseWriter, *http.Request) {}, func(n int, c net.Conn) bool {
			if n <= lost {
				hold(c)
			}
			return n <= lost
		})
		p := prober()
		p.Timeout, p.Budget, p.patience = 500*time.Millisecond, 20*time.Second, 200*time.Millisecond
		e := p.Endpoint(context.Background(), target(port))
		if e.Status != facts.StatusOK || len(e.Gaps) > 0 || len(e.Web.Secure) == 0 || e.Web.Secure[0].Status != 200 {
			t.Errorf("%d lost: %s %q, gaps %v, web %+v", lost, e.Status, e.Reason, e.Gaps, e.Web)
		}
	}
}

// A server that only answers raw questions in time has neither a damaged
// certificate nor settings that keep a current client out.
func TestHandshakeNeverEnds(t *testing.T) {
	hold := hang(t)
	port := byVersion(t, func(_ uint16, own bool, c net.Conn) bool {
		if own {
			hold(c)
		}
		return own
	})
	for _, only := range []uint16{0, tlswire.TLS13} { // TLS 1.3 hides the certificate
		p := prober()
		p.Timeout, p.Budget, p.patience = 500*time.Millisecond, 20*time.Second, 200*time.Millisecond
		if only != 0 {
			port = byVersion(t, func(v uint16, own bool, c net.Conn) bool {
				if own || v != only {
					hold(c)
				}
				return own || v != only
			})
		}
		e := p.Endpoint(context.Background(), target(port))
		if e.Status != facts.StatusOK {
			t.Fatalf("%s %q", e.Status, e.Reason)
		}
		if h := e.Web.Secure; len(h) != 1 || h[0].OldTLS || !h[0].NoConn {
			t.Errorf("web %+v", h)
		}
		unread := slices.ContainsFunc(e.Gaps, func(g facts.Gap) bool { return g.What == "certificate" })
		if (e.Leaf() == nil) != (only != 0) || unread != (only != 0) {
			t.Errorf("leaf %v, gaps %v", e.Leaf() != nil, e.Gaps)
		}
		for _, c := range e.TLS.Chains {
			if c.Bad != "" {
				t.Errorf("damaged: %s", c.Bad)
			}
		}
	}
}
