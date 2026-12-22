package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/testpki"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

const host = "www.example.test"

var ca = testpki.Root("CA", testpki.P384)

// gate is a listener that counts connections and can misbehave. do gets the
// number of the connection and returns true if it dealt with it.
type gate struct {
	net.Listener
	n  atomic.Int32
	do func(n int, c net.Conn) bool
}

func (g *gate) Accept() (net.Conn, error) {
	for {
		c, err := g.Listener.Accept()
		if err != nil {
			return nil, err
		}
		n := int(g.n.Add(1))
		if g.do == nil || !g.do(n, c) {
			return c, nil
		}
	}
}

func listen(t *testing.T, do func(int, net.Conn) bool) (*gate, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return &gate{Listener: l, do: do}, l.Addr().(*net.TCPAddr).Port
}

func config(names ...string) *tls.Config {
	leaf := ca.Leaf(names)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Cert.Raw, ca.Cert.Raw}, PrivateKey: leaf.Key}}}
}

func website(t *testing.T, cfg *tls.Config, h http.HandlerFunc, do func(int, net.Conn) bool) (*gate, int) {
	g, port := listen(t, do)
	s := &http.Server{Handler: h, ErrorLog: nil, TLSConfig: cfg}
	s.ErrorLog = quiet
	go s.Serve(tls.NewListener(g, cfg))
	t.Cleanup(func() { s.Close() })
	return g, port
}

func prober(addrs ...string) *Prober {
	p := New(2*time.Second, "padlockgo-test")
	p.PlainPort = 1
	p.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range append([]string{"127.0.0.1"}, addrs...) {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	return p
}

func target(port int) facts.Target {
	return facts.Target{Scheme: "https", Host: host, Port: port, Origin: facts.Given}
}

// A server with the usual settings needs few connections, never more than two
// at a time, and shows everything.
func TestHealthyServer(t *testing.T) {
	cfg := config(host)
	hsts := func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "padlockgo-test" || r.Method != "GET" {
			t.Errorf("%s from %q", r.Method, r.UserAgent())
		}
		w.Header().Set("Strict-Transport-Security", "max-age=1")
	}
	g, port := website(t, cfg, hsts, nil)
	p, most := counting()
	e := p.Endpoint(context.Background(), target(port))
	if e.Status != facts.StatusOK || len(e.Gaps) > 0 {
		t.Fatalf("%s %s %v", e.Status, e.Reason, e.Gaps)
	}
	versions(t, e, tlswire.TLS12, tlswire.TLS13)
	if e.TLS.PostQuantum != facts.Yes || len(e.TLS.Suites[tlswire.TLS12]) == 0 || !e.Leaf().Equal(e.Servers[0].Chain.Leaf()) {
		t.Errorf("%+v", e.TLS)
	}
	if len(e.Web.Secure) != 1 || e.Web.Secure[0].Status != 200 || !slices.Equal(e.Web.Secure[0].HSTS, []string{"max-age=1"}) {
		t.Errorf("%+v", e.Web)
	}
	if n := int(g.n.Load()); n >= 25 || n > e.Connections {
		t.Errorf("%d connections, reported %d", n, e.Connections)
	}
	if most.Load() > 2 {
		t.Errorf("%d connections at a time", most.Load())
	}
	t.Logf("%d connections", e.Connections)
}

// Thirty names on one server are the rule for small companies. The server must
// not get the connections of all of them at once.
func TestManyNamesOnOneServer(t *testing.T) {
	_, port := website(t, config(host), func(http.ResponseWriter, *http.Request) {}, nil)
	p, most := counting()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if e := p.Endpoint(context.Background(), target(port)); e.Status != facts.StatusOK || len(e.Gaps) > 0 {
				t.Errorf("%s %v", e.Status, e.Gaps)
			}
		})
	}
	wg.Wait()
	if most.Load() > 4 {
		t.Errorf("%d connections at a time", most.Load())
	}
}

// counting returns a Prober and the most connections it had open at a time. It
// counts on this side: a server notices the end of a connection a little later.
func counting() (*Prober, *atomic.Int32) {
	var open, most atomic.Int32
	p := prober()
	p.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		n := open.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		return &counted{Conn: c, open: &open}, nil
	}
	return p, &most
}

type counted struct {
	net.Conn
	open *atomic.Int32
	once sync.Once
}

func (c *counted) Close() error {
	c.once.Do(func() { c.open.Add(-1) })
	return c.Conn.Close()
}

// hello reads a ClientHello and says which newest version it offers.
func helloVersion(c net.Conn) (uint16, []byte) {
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	head := make([]byte, 5)
	if _, err := io.ReadFull(c, head); err != nil {
		return 0, nil
	}
	if head[0]&0x80 != 0 {
		return tlswire.SSL20, head
	}
	body := make([]byte, int(head[3])<<8|int(head[4]))
	if _, err := io.ReadFull(c, body); err != nil {
		return 0, nil
	}
	v := uint16(body[4])<<8 | uint16(body[5])
	if strings.Contains(string(body), "\x00\x2b\x00\x03\x02\x03\x04") {
		v = tlswire.TLS13
	}
	return v, append(head, body...)
}

type replay struct {
	net.Conn
	r io.Reader
}

func (c replay) Read(b []byte) (int, error) { return c.r.Read(b) }

// byVersion runs a server that first shows do the version of every hello, and
// whether it is one of crypto/tls (own) or a raw question. do returns true if
// it dealt with the connection.
func byVersion(t *testing.T, do func(version uint16, own bool, c net.Conn) bool) int {
	cfg := config(host)
	g, port := listen(t, nil)
	go func() {
		for {
			c, err := g.Accept()
			if err != nil {
				return
			}
			go func() {
				v, raw := helloVersion(c)
				if do(v, strings.Contains(string(raw), "http/1.1"), c) {
					return
				}
				defer c.Close()
				c.SetReadDeadline(time.Time{})
				tc := tls.Server(replay{c, io.MultiReader(strings.NewReader(string(raw)), c)}, cfg)
				if tc.Handshake() == nil {
					io.WriteString(tc, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
				}
			}()
		}
	}()
	return port
}

// Many firewalls and old servers hang up instead of sending an alert. That
// means "no" only if the server still answers what it answered before.
func TestHangsUpOnOldVersions(t *testing.T) {
	port := byVersion(t, func(v uint16, _ bool, c net.Conn) bool {
		if v < tlswire.TLS12 {
			c.Close()
			return true
		}
		return false
	})
	e := prober().Endpoint(context.Background(), target(port))
	if e.Status != facts.StatusOK || len(e.Gaps) > 0 {
		t.Fatalf("%s %s %v", e.Status, e.Reason, e.Gaps)
	}
	versions(t, e, tlswire.TLS12, tlswire.TLS13)
}

// A server that shuts PadlockGo out after some connections must not be
// reported as "supports only what was seen until then".
func TestShutOut(t *testing.T) {
	_, port := website(t, config(host), func(http.ResponseWriter, *http.Request) {}, func(n int, c net.Conn) bool {
		if n > 6 {
			c.Close()
			return true
		}
		return false
	})
	e := prober().Endpoint(context.Background(), target(port))
	if e.Status != facts.StatusOK || len(e.Gaps) == 0 {
		t.Fatalf("%s, gaps %v, versions %v", e.Status, e.Gaps, e.TLS.Versions)
	}
	for v, s := range e.TLS.Versions {
		if s == facts.No && v >= tlswire.TLS12 {
			t.Errorf("%s: a shut door was taken for no", tlswire.VersionName(v))
		}
	}
}

// A server that lets every connection hang must not hold up the run.
func TestSlowServer(t *testing.T) {
	hold := make(chan struct{})
	defer close(hold)
	_, port := website(t, config(host), func(http.ResponseWriter, *http.Request) {}, func(n int, c net.Conn) bool {
		if n == 1 {
			return false
		}
		go func() { <-hold; c.Close() }()
		return true
	})
	p := prober()
	p.Timeout, p.Budget = 400*time.Millisecond, time.Second
	start := time.Now()
	e := p.Endpoint(context.Background(), target(port))
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
	if len(e.Gaps) == 0 || e.TLS.Versions[tlswire.TLS12] == facts.No {
		t.Errorf("gaps %v, versions %v", e.Gaps, e.TLS.Versions)
	}
	if !slices.ContainsFunc(e.Gaps, func(g facts.Gap) bool { return g.Reason == errSlow.Error() }) {
		t.Errorf("%v", e.Gaps)
	}
}

func TestNotAServer(t *testing.T) {
	speak := func(text string) func(int, net.Conn) bool {
		return func(_ int, c net.Conn) bool {
			go func() { helloVersion(c); io.WriteString(c, text); c.Close() }()
			return true
		}
	}
	_, plain := website(t, config(host), nil, speak("HTTP/1.1 400 Bad Request\r\n\r\n"))
	_, mute := website(t, config(host), nil, speak(""))
	closed, port := listen(t, nil)
	closed.Close()
	for name, tc := range map[string]struct {
		port   int
		status facts.Status
		reason string
	}{
		"HTTP":        {plain, facts.StatusNoTLS, "not with TLS"},
		"hangs up":    {mute, facts.StatusNoTLS, "closes the connection"},
		"port closed": {port, facts.StatusUnreachable, "refused"},
	} {
		e := prober().Endpoint(context.Background(), target(tc.port))
		if e.Status != tc.status || !strings.Contains(e.Reason, tc.reason) || e.TLS != nil {
			t.Errorf("%s: %s, %q", name, e.Status, e.Reason)
		}
	}
}

func TestDNSFailures(t *testing.T) {
	for want, err := range map[facts.Status]error{
		facts.StatusNoDNS:  &net.DNSError{IsNotFound: true},
		facts.StatusFailed: &net.DNSError{IsTimeout: true},
	} {
		p := prober()
		p.Lookup = func(context.Context, string) ([]netip.Addr, error) { return nil, err }
		if e := p.Endpoint(context.Background(), target(443)); e.Status != want || e.Reason == "" {
			t.Errorf("%v: %s %q", err, e.Status, e.Reason)
		}
	}
	p := prober()
	p.HaveIPv6 = false
	p.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2606:4700::1")}, nil
	}
	if e := p.Endpoint(context.Background(), target(443)); e.Status != facts.StatusFailed || len(e.SkippedAddresses) != 1 {
		t.Errorf("%+v", e)
	}
}

func TestWrongPortForFirstAddress(t *testing.T) {
	_, port := website(t, config(host), func(http.ResponseWriter, *http.Request) {}, nil)
	p := prober()
	p.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		// Nothing listens on the first one.
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}, nil
	}
	e := p.Endpoint(context.Background(), target(port))
	if e.Status != facts.StatusOK || len(e.Servers) != 2 {
		t.Fatalf("%+v", e)
	}
	if e.Servers[1].Err == "" || !e.Servers[1].Down {
		t.Skip("127.0.0.2 answers too on this system")
	}
}

// A firewall that stops answering after a number of connections must not make
// the other addresses look dead (seen on a public site), and neither must one
// lost packet.
func TestOtherAddressesComeFirst(t *testing.T) {
	_, port := website(t, config(host), func(http.ResponseWriter, *http.Request) {}, nil)
	silent := &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}
	for name, tc := range map[string]struct {
		answers func(all, other int32) bool
		down    bool
	}{
		"limit after eight connections": {func(all, _ int32) bool { return all <= 8 }, false},
		"first packet lost":             {func(_, other int32) bool { return other > 1 }, false},
		"really dead":                   {func(int32, int32) bool { return false }, true},
	} {
		var all, other atomic.Int32
		p := prober("192.0.2.2")
		p.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			n := all.Add(1)
			if strings.HasPrefix(addr, "192.0.2.2:") {
				if !tc.answers(n, other.Add(1)) {
					return nil, silent
				}
				addr = strings.Replace(addr, "192.0.2.2", "127.0.0.1", 1)
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		e := p.Endpoint(context.Background(), target(port))
		if len(e.Servers) != 2 || e.Servers[1].Down != tc.down || (len(e.Servers[1].Chain.Certs) > 0) == tc.down {
			t.Errorf("%s: %+v", name, e.Servers)
		}
	}
}

// The first request may be lost; what is reported must be the second answer.
func TestLostRequest(t *testing.T) {
	var n atomic.Int32
	_, port := website(t, config(host), func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) == 1 {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Strict-Transport-Security", "max-age=1")
	}, nil)
	e := prober().Endpoint(context.Background(), target(port))
	if w := e.Web.Secure[0]; w.Err != "" || len(w.HSTS) != 1 {
		t.Errorf("%+v", w)
	}
}

func TestErrorsNameNoAddress(t *testing.T) {
	reset := &net.OpError{Op: "read", Net: "tcp", Source: &net.TCPAddr{IP: net.IPv4(192, 168, 0, 5), Port: 1}, Err: &os.SyscallError{Syscall: "wsarecv", Err: syscall.ECONNRESET}}
	other := &net.OpError{Op: "read", Net: "tcp", Source: &net.TCPAddr{IP: net.IPv4(192, 168, 0, 5), Port: 1}, Err: &os.SyscallError{Syscall: "wsarecv", Err: errors.New("something new.")}}
	for _, text := range []string{dialError(reset), tlsError(reset), webError(reset), dialError(other), tlsError(other), webError(other)} {
		if strings.Contains(text, "192.168") || strings.Contains(text, "wsarecv") || strings.HasSuffix(text, ".") {
			t.Errorf("%q", text)
		}
	}
}

func TestRedirects(t *testing.T) {
	var port, plain int
	site := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/a", 302)
		case "/a":
			w.Header().Set("Location", fmt.Sprintf("http://user:secret@%s:%d/plain#x", host, plain))
			w.WriteHeader(301)
		}
	}
	_, port = website(t, config(host), site, nil)
	g, pp := listen(t, nil)
	plain = pp
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != fmt.Sprintf("%s:%d", host, plain) {
			t.Errorf("Host: %s", r.Host)
		}
		if r.URL.Path == "/" {
			w.Header().Set("Location", fmt.Sprintf("https://%s:%d", host, port))
			w.WriteHeader(301)
		}
	})}
	go s.Serve(g)
	defer s.Close()
	p := prober()
	p.PlainPort = plain
	e := p.Endpoint(context.Background(), target(port))
	var got []string
	for _, h := range e.Web.Secure {
		got = append(got, fmt.Sprint(h.Status, " ", strings.NewReplacer(fmt.Sprint(":", port), "", fmt.Sprint(":", plain), "").Replace(h.URL), " ", h.Err))
	}
	want := []string{"302 https://" + host + "/ ", "301 https://" + host + "/a ", "200 http://" + host + "/plain "}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if e.Web.PlainState != facts.Yes || e.Web.Plain[0].Status != 301 || len(e.Web.Plain) < 2 || !strings.HasPrefix(e.Web.Plain[1].URL, "https://") {
		t.Errorf("%+v", e.Web)
	}
}

func TestClientCertificateRequired(t *testing.T) {
	cfg := config(host)
	cfg.ClientAuth = tls.RequireAnyClientCert
	_, port := website(t, cfg, func(http.ResponseWriter, *http.Request) {}, nil)
	e := prober().Endpoint(context.Background(), target(port))
	if e.Status != facts.StatusOK || !e.TLS.ClientCertRequired || e.Leaf() == nil {
		t.Errorf("%s %s, client certificate %v", e.Status, e.Reason, e.TLS != nil && e.TLS.ClientCertRequired)
	}
}

func TestInterrupted(t *testing.T) {
	_, port := website(t, config(host), func(http.ResponseWriter, *http.Request) {}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := prober().Endpoint(ctx, target(port))
	if e.Status == facts.StatusOK && len(e.Gaps) == 0 {
		t.Errorf("%+v", e)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Error("unexpected")
	}
}
