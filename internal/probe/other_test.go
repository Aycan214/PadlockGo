package probe

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

// twoServers sends the connections to 192.0.2.2 to the server on port other.
func twoServers(other int) *Prober {
	p := prober("192.0.2.2")
	p.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "192.0.2.2:") {
			addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(other))
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	return p
}

// A second address can be a forgotten server. A few connections show what is
// worse there, and none of it is mixed up with the first one.
func TestFurtherAddress(t *testing.T) {
	page := func(hsts string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if hsts != "" {
				w.Header().Set("Strict-Transport-Security", hsts)
			}
		}
	}
	good, port := website(t, config(host), page("max-age=31536000"), nil)
	prober().Endpoint(t.Context(), target(port))
	alone := good.n.Load()

	// A sound one is done after three.
	sound, other := website(t, config(host), page("max-age=1"), nil)
	e := twoServers(other).Endpoint(t.Context(), target(port))
	if n := sound.n.Load(); n != 3 || len(e.Servers) != 2 || len(e.Servers[1].Gaps) > 0 {
		t.Errorf("%d connections to a sound further address, %+v", n, e.Servers)
	}
	before := good.n.Load()

	old := config("other.example.test")
	old.MinVersion, old.MaxVersion = tls.VersionTLS10, tls.VersionTLS12
	old.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA}
	forgotten, other := website(t, old, page(""), nil)
	e = twoServers(other).Endpoint(t.Context(), target(port))
	if e.Status != facts.StatusOK || len(e.Servers) != 2 || len(e.Gaps) > 0 {
		t.Fatalf("%s %q, servers %+v, gaps %v", e.Status, e.Reason, e.Servers, e.Gaps)
	}
	s := e.Servers[1]
	if s.TLS == nil || s.Web == nil || len(s.Web.Secure) != 1 || len(s.Gaps) > 0 {
		t.Fatalf("%+v", s)
	}
	for v, want := range map[uint16]facts.State{tlswire.SSL30: facts.No, tlswire.TLS11: facts.Yes, tlswire.TLS12: facts.Yes, tlswire.TLS13: facts.No} {
		if got := s.TLS.Versions[v]; got != want {
			t.Errorf("%s: %s, want %s", tlswire.VersionName(v), got, want)
		}
	}
	if !slices.Contains(s.TLS.Suites[tlswire.TLS12], tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA) || !s.TLS.Partial {
		t.Errorf("ciphers %x, partial %v", s.TLS.Suites, s.TLS.Partial)
	}
	if h := s.Web.Secure[0]; h.Status != 200 || len(h.HSTS) > 0 || len(e.Web.Secure[0].HSTS) != 1 {
		t.Errorf("page %+v", h)
	}
	if s.Chain.Leaf() == nil || s.Chain.Leaf().DNSNames[0] != "other.example.test" || len(s.TLS.Chains) != 1 || len(e.TLS.Chains) != 1 || e.Leaf().DNSNames[0] != host {
		t.Errorf("certificates: %+v and %+v", e.TLS.Chains, s.TLS.Chains)
	}
	if e.TLS.Versions[tlswire.TLS11] != facts.No || e.TLS.Partial {
		t.Errorf("the first server: %+v", e.TLS)
	}
	if n := forgotten.n.Load(); n > 6 {
		t.Errorf("%d connections to the further address", n)
	}
	if n := good.n.Load() - before; n != alone {
		t.Errorf("%d connections to the first address, %d without the other one", n, alone)
	}
	// Nothing listens on port 80, but that was a connection as well.
	if want := int(good.n.Load() - before + forgotten.n.Load() + 1); e.Connections != want {
		t.Errorf("counted %d connections, there were %d", e.Connections, want)
	}
}

// Without a page at the first address there is nothing to compare, and waiting
// for the page of every other one would use up the time for the questions.
func TestFurtherPageOnlyIfTheFirstOneOpens(t *testing.T) {
	_, port := website(t, config(host), func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, nil)
	var pages atomic.Int32
	_, other := website(t, config(host), func(http.ResponseWriter, *http.Request) { pages.Add(1) }, nil)
	e := twoServers(other).Endpoint(t.Context(), target(port))
	if len(e.Servers) != 2 || e.Web.Secure[0].Err == "" {
		t.Fatalf("%+v, %+v", e.Servers, e.Web)
	}
	if s := e.Servers[1]; pages.Load() > 0 || s.Web != nil || s.TLS.Versions[tlswire.TLS11] != facts.No {
		t.Errorf("%d pages, %+v", pages.Load(), s)
	}
}

// What the further address doesn't answer is a gap there, not in what is
// known about the first one.
func TestFurtherAddressGoesSilent(t *testing.T) {
	page := func(http.ResponseWriter, *http.Request) {}
	_, port := website(t, config(host), page, nil)
	_, other := website(t, config(host), page, func(n int, c net.Conn) bool {
		if n > 1 {
			c.Close()
		}
		return n > 1
	})
	e := twoServers(other).Endpoint(t.Context(), target(port))
	if len(e.Servers) != 2 || len(e.Gaps) > 0 {
		t.Fatalf("%+v, gaps %v", e.Servers, e.Gaps)
	}
	s := e.Servers[1]
	if s.TLS == nil || len(s.Gaps) == 0 || s.TLS.Versions[tlswire.TLS11] != facts.Unknown || s.TLS.Versions[tlswire.TLS13] != facts.Yes {
		t.Errorf("%+v, %+v", s, s.TLS)
	}
}
