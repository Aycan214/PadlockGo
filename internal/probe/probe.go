// Package probe looks at one endpoint: which addresses it has, what TLS it
// speaks, which certificates it sends and what its website answers. It only
// collects facts and is gentle: two connections at a time, ordinary
// handshakes, one GET request per page.
package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/starttls"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

// Prober checks endpoints. The zero value works; New sets the defaults.
type Prober struct {
	Timeout   time.Duration
	UserAgent string
	// Budget is the time for one endpoint, all connections together. A server
	// that lets every connection wait must not hold up the whole run.
	Budget time.Duration
	// PerHost is how many connections to one endpoint are open at a time.
	PerHost int
	// PerAddress is how many endpoints at the same address are examined at a
	// time: often all names of a company lead to one server.
	PerAddress int
	// MaxConns ends the questions to an endpoint that accepts everything.
	MaxConns int
	// MaxAddrs is how many addresses of a name are compared.
	MaxAddrs int
	// PlainPort is where http:// is expected, 80 except in tests.
	PlainPort int
	// Lookup resolves a name, for tests.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// Dial opens a connection, for tests.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// HaveIPv6 says whether this machine can reach IPv6 addresses.
	HaveIPv6 bool
	// patience is how long a server that is quick otherwise may be silent
	// before that counts as an answer.
	patience time.Duration

	mu sync.Mutex
	// spent counts the connections to databases, see databaseMost.
	spent map[netip.AddrPort]int
	busy  map[netip.Addr]chan struct{}
}

// turn waits until addr is free enough for one more endpoint.
func (p *Prober) turn(ctx context.Context, addr netip.Addr) (done func(), err error) {
	p.mu.Lock()
	if p.busy == nil {
		p.busy = map[netip.Addr]chan struct{}{}
	}
	slots := p.busy[addr]
	if slots == nil {
		slots = make(chan struct{}, max(1, p.PerAddress))
		p.busy[addr] = slots
	}
	p.mu.Unlock()
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// New returns a Prober with the default limits.
func New(timeout time.Duration, userAgent string) *Prober {
	return &Prober{
		Timeout: timeout, Budget: 6 * timeout, UserAgent: userAgent, PerHost: 2, PerAddress: 2, MaxConns: 150, MaxAddrs: 8, PlainPort: 80, patience: 3 * time.Second,
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		HaveIPv6: haveIPv6(),
	}
}

// haveIPv6 looks for a route; connecting a UDP socket sends nothing.
func haveIPv6() bool {
	c, err := net.Dial("udp6", "[2606:4700:4700::1111]:53")
	if err != nil {
		return false
	}
	defer c.Close()
	addr, ok := c.LocalAddr().(*net.UDPAddr)
	return ok && addr.IP.IsGlobalUnicast() && !addr.IP.IsPrivate()
}

var errSlow = errors.New(i18n.N("the server answers too slowly, so PadlockGo stopped asking"))

// TooSlow reports whether reason says that the time for a server was up.
func TooSlow(reason string) bool { return reason == i18n.T(errSlow.Error()) }

// slow reports whether the time for the server is up. The deadline of a
// connection may pass a moment before the one of its context.
func slow(ctx context.Context) bool {
	end, ok := ctx.Deadline()
	return ok && !errors.Is(ctx.Err(), context.Canceled) && time.Until(end) < 20*time.Millisecond
}

// databaseMost is how many connections one MySQL or MariaDB server gets in a
// run, databaseAim how many are the plan. Each one without a login counts
// towards max_connect_errors (100 by default), after which the server blocks
// this address for everybody behind it. That is why no option changes this.
const (
	databaseMost = 10
	databaseAim  = 5
)

var errSpent = errors.New(i18n.N("PadlockGo stopped after its limit of connections to one server"))

// spend counts a connection to a database and says no after the last one.
func (p *Prober) spend(to netip.AddrPort) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.spent == nil {
		p.spent = map[netip.AddrPort]int{}
	}
	if p.spent[to] >= databaseMost {
		return errSpent
	}
	p.spent[to]++
	return nil
}

// left is how many connections of a limit remain for the examined address.
func (s *session) left(limit int) int {
	s.Prober.mu.Lock()
	defer s.Prober.mu.Unlock()
	return limit - s.spent[netip.AddrPortFrom(s.addr, uint16(s.target.Port))]
}

func (s *session) database() bool { return s.target.Scheme == "mysql" }

// because words err, unless the reason is that the time was up.
func because(ctx context.Context, err error, words func(error) string) string {
	if slow(ctx) {
		return i18n.T(errSlow.Error())
	}
	return words(err)
}

// glanceMost is how many connections a further address of a name gets.
const glanceMost = 10

// session is the check of one address: the one that is examined in full, or
// a further one that gets a few questions.
type session struct {
	*Prober
	target facts.Target
	addr   netip.Addr
	slots  chan struct{} // shared by all addresses of the name
	conns  atomic.Int32
	most   int  // connections
	glance bool // a further address
	page   bool // and its page is worth a request

	mu sync.Mutex
	// base is a hello this server accepts, to tell "no" from "gone".
	base *tlswire.Hello
	// drops counts the times a dropped connection proved to mean "no".
	drops int
	// took is the longest time the server needed for an answer.
	took time.Duration
	// late says why there was no complete handshake, if it was only too slow.
	late string
	gaps []facts.Gap
	tls  *facts.TLS
}

func (p *Prober) session(t facts.Target, slots chan struct{}) *session {
	return &session{Prober: p, target: t, slots: slots, most: p.MaxConns, tls: &facts.TLS{Versions: map[uint16]facts.State{}, Suites: map[uint16][]uint16{}}}
}

// further is a session for another address of the same name.
func (s *session) further(a netip.Addr, page bool) *session {
	o := s.Prober.session(s.target, s.slots)
	o.addr, o.most, o.glance, o.page, o.tls.Partial = a, min(s.most, glanceMost), true, page, true
	return o
}

// Endpoint examines t.
func (p *Prober) Endpoint(ctx context.Context, t facts.Target) *facts.Endpoint {
	e := &facts.Endpoint{Target: t, Status: facts.StatusOK}
	addrs, err := p.resolve(ctx, t.Host)
	if err != nil {
		e.Status, e.Reason = dnsFailure(err)
		return e
	}
	for _, a := range addrs {
		if a.Is6() && !p.HaveIPv6 && !a.IsLoopback() {
			e.SkippedAddresses = append(e.SkippedAddresses, a)
			continue
		}
		e.Addresses = append(e.Addresses, a)
	}
	if len(e.Addresses) == 0 {
		e.Status, e.Reason = facts.StatusFailed, i18n.T("it only has IPv6 addresses and this machine has no IPv6")
		return e
	}
	if len(e.Addresses) > p.MaxAddrs {
		e.SkippedAddresses = append(e.SkippedAddresses, e.Addresses[p.MaxAddrs:]...)
		e.Addresses = e.Addresses[:p.MaxAddrs]
	}

	done, err := p.turn(ctx, e.Addresses[0])
	if err != nil {
		e.Status, e.Reason = facts.StatusFailed, i18n.T("the run was interrupted")
		return e
	}
	defer done()

	s := p.session(t, make(chan struct{}, p.PerHost))
	var others []*session
	defer func() {
		e.Connections = int(s.conns.Load())
		for _, o := range others {
			e.Connections += int(o.conns.Load())
		}
		e.Gaps = append(e.Gaps, s.gaps...)
	}()

	// Everything has to be over at the end; the questions stop a little
	// earlier and leave time for the control and for port 80.
	budget := p.Budget
	if budget <= 0 {
		budget = 6 * p.Timeout
	}
	reserve := min(p.Timeout, budget/4)
	all, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	most, cancel := context.WithTimeout(ctx, budget-reserve)
	defer cancel()

	// The first address that answers is examined in full.
	var web *facts.Web
	examined := -1
	for i, a := range e.Addresses {
		s.addr = a
		srv, w, ok := s.first(most)
		if !ok && TooSlow(srv.Err) {
			break // nothing is known about this address
		}
		e.Servers = append(e.Servers, srv)
		web = w
		if ok {
			examined = i
			break
		}
		if most.Err() != nil {
			break
		}
	}
	if len(e.Servers) == 0 {
		e.Status, e.Reason = facts.StatusFailed, i18n.T(errSlow.Error())
		return e
	}
	if examined < 0 {
		e.Status, e.Reason = verdict(e.Servers)
		if t.HTTP() && e.Status != facts.StatusFailed {
			e.Web = &facts.Web{}
			s.plain(all, e.Web)
		}
		return e
	}
	e.TLS = s.tls
	e.Web = web

	// The other addresses come before the many questions to the first one: a
	// firewall that limits connections would make them look dead afterwards.
	var wg sync.WaitGroup
	page := web != nil && len(web.Secure) > 0 && web.Secure[0].Err == ""
	for _, a := range e.Addresses[examined+1:] {
		others = append(others, s.further(a, page))
	}
	servers := make([]facts.Server, len(others))
	for i, o := range others {
		wg.Go(func() { servers[i] = o.other(most) })
	}
	wg.Wait()

	if s.database() {
		s.sparse(most)
	} else {
		wg.Go(func() { s.modern(most) })
		wg.Go(func() { s.legacy(most) })
		wg.Wait()
	}
	if s.late != "" && len(s.tls.Chains) == 0 {
		s.gap(i18n.T("certificate"), s.late)
	}
	if s.drops > 0 && ctx.Err() == nil && !s.control(all) {
		s.gap(i18n.T("TLS versions and ciphers"), i18n.T("the server stopped answering while it was being checked, so a dropped connection may not have been a refusal"))
	}

	for i, o := range others {
		wg.Go(func() {
			if servers[i].Down && ctx.Err() == nil && !s.database() {
				servers[i] = o.other(all) // still no answer?
			}
			if servers[i].TLS != nil {
				o.few(most)
				servers[i].Gaps = o.gaps
			}
		})
	}
	if t.HTTP() {
		wg.Go(func() { s.plain(all, web) })
	}
	wg.Wait()
	for _, o := range servers {
		if TooSlow(o.Err) {
			s.gap(o.Addr.String(), o.Err) // not down, just not looked at
			continue
		}
		e.Servers = append(e.Servers, o)
	}
	return e
}

func (p *Prober) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	addrs, err := p.Lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	// IPv4 first: every machine that runs PadlockGo can reach it.
	slices.SortStableFunc(addrs, func(a, b netip.Addr) int {
		if a.Is4() != b.Is4() {
			if a.Is4() {
				return -1
			}
			return 1
		}
		return a.Compare(b)
	})
	return slices.Compact(addrs), nil
}

func dnsFailure(err error) (facts.Status, string) {
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		return facts.StatusNoDNS, i18n.T("the name has no address in DNS")
	}
	if errors.As(err, &de) && de.IsTimeout || errors.Is(err, context.DeadlineExceeded) {
		return facts.StatusFailed, i18n.T("the DNS lookup timed out")
	}
	return facts.StatusFailed, i18n.Tf("the DNS lookup failed: %s", err)
}

// verdict sums up addresses of which none could be examined.
func verdict(servers []facts.Server) (facts.Status, string) {
	down := 0
	for _, s := range servers {
		if s.Down {
			down++
		}
	}
	last := servers[len(servers)-1]
	if down == len(servers) {
		return facts.StatusUnreachable, last.Err
	}
	for _, s := range servers {
		if s.Away {
			return facts.StatusFailed, s.Err
		}
		if !s.Down {
			return facts.StatusNoTLS, s.Err
		}
	}
	return facts.StatusFailed, last.Err
}

// conn returns its slot when it is closed.
type conn struct {
	net.Conn
	once sync.Once
	free func()
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.free)
	return err
}

// plainTextError is a failure of the part before TLS.
type plainTextError struct{ err error }

func (e plainTextError) Error() string { return e.err.Error() }
func (e plainTextError) Unwrap() error { return e.err }

// until is when a step has to end.
func (s *session) until(ctx context.Context) time.Time {
	t := time.Now().Add(s.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(t) {
		return d
	}
	return t
}

// dial connects to addr and runs STARTTLS if the protocol needs it.
func (s *session) dial(ctx context.Context, addr netip.Addr, port int, plain bool) (net.Conn, error) {
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if s.database() {
		if err := s.spend(netip.AddrPortFrom(addr, uint16(port))); err != nil {
			<-s.slots
			return nil, err
		}
	}
	s.conns.Add(1)
	open := s.Dial
	if open == nil {
		open = (&net.Dialer{Timeout: s.Timeout}).DialContext
	}
	raw, err := open(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(port)))
	if err != nil {
		<-s.slots
		if s.database() {
			s.conns.Add(-1) // the server has not seen it
		}
		return nil, err
	}
	c := &conn{Conn: raw, free: func() { <-s.slots }}
	c.SetDeadline(s.until(ctx))
	if !plain && starttls.Needed(s.target.Scheme) {
		if err := starttls.Start(c, s.target.Scheme, s.target.Host); err != nil {
			c.Close()
			return nil, plainTextError{err}
		}
	}
	return c, nil
}

func (s *session) sni() string {
	if _, err := netip.ParseAddr(s.target.Host); err == nil {
		return ""
	}
	return s.target.Host
}

// allSuites makes crypto/tls accept whatever it can: judging is not its job.
var allSuites = func() []uint16 {
	var out []uint16
	for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		out = append(out, c.ID)
	}
	return out
}()

// handshake is what a full handshake showed, even if it did not succeed.
type handshake struct {
	conn       *tls.Conn
	chain      facts.Chain
	clientCert bool
	err        error
	dialed     bool
}

// shake does one complete handshake with crypto/tls.
func (s *session) shake(ctx context.Context, addr netip.Addr, alpn bool) handshake {
	c, err := s.dial(ctx, addr, s.target.Port, false)
	if err != nil {
		var pt plainTextError
		return handshake{err: err, dialed: errors.As(err, &pt)}
	}
	h := handshake{dialed: true}
	cfg := &tls.Config{
		ServerName: s.sni(),
		// PadlockGo judges the chain itself, for four root stores and any date.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       allSuites,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			h.chain = facts.ParseChain(raw)
			return nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			h.clientCert = true
			return &tls.Certificate{}, nil
		},
	}
	if alpn && s.target.HTTP() {
		cfg.NextProtos = []string{"http/1.1"}
	}
	tc := tls.Client(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		h.err = err
		return h
	}
	h.conn = tc
	return h
}

// greeted keeps what a complete handshake showed and opens the page over it.
func (s *session) greeted(ctx context.Context, h handshake, srv *facts.Server, web *facts.Web) {
	defer h.conn.Close()
	st := h.conn.ConnectionState()
	s.tls.Negotiated, s.tls.NegotiatedCS, s.tls.ALPN = st.Version, st.CipherSuite, st.NegotiatedProtocol
	s.setVersion(st.Version, facts.Yes)
	if s.database() || s.glance {
		s.learn(tlswire.TLS13, tlswire.Reply{Version: st.Version, Suite: st.CipherSuite})
		if st.Version == tlswire.TLS13 {
			s.tls.Groups = []uint16{uint16(st.CurveID)}
		}
	}
	s.tls.SCTs, s.tls.Staple = st.SignedCertificateTimestamps, st.OCSPResponse
	if tlswire.LookupGroup(uint16(st.CurveID)).PostQuantum {
		s.tls.PostQuantum = facts.Yes
	}
	if st.Version <= tlswire.TLS12 && st.CurveID != 0 {
		s.tls.Curves12 = []uint16{uint16(st.CurveID)}
	}
	hello := s.hello(st.Version)
	s.base = &hello
	s.addChain(h.chain)
	srv.Chain = h.chain
	if web != nil {
		s.secure(ctx, web, h.conn, !h.clientCert)
		if h.clientCert && len(web.Secure) > 0 && web.Secure[0].Err != "" {
			s.tls.ClientCertRequired = true
		}
	}
}

// first makes contact: one normal handshake, or, when crypto/tls can't talk
// to this server, a raw hello. ok means that the server speaks TLS.
func (s *session) first(ctx context.Context) (srv facts.Server, web *facts.Web, ok bool) {
	srv.Addr = s.addr
	if s.target.HTTP() {
		web = &facts.Web{}
	}
	start := time.Now()
	h := s.shake(ctx, s.addr, true)
	if h.err != nil && h.dialed && isTimeout(h.err) && !slow(ctx) {
		start = time.Now()
		h = s.shake(ctx, s.addr, true) // one lost answer is no answer yet
	}
	if h.err == nil {
		s.answered(time.Since(start))
	}
	if h.err != nil && h.dialed && strings.Contains(h.err.Error(), "no application protocol") {
		h = s.shake(ctx, s.addr, false)
	}
	if h.err != nil && !h.dialed {
		// One retry: a single lost packet must not look like a dead server.
		if ctx.Err() == nil && !isRefused(h.err) {
			h = s.shake(ctx, s.addr, true)
		}
		if h.err != nil && !h.dialed {
			srv.Err, srv.Down, srv.Silent = because(ctx, h.err, dialError), true, isTimeout(h.err)
			return srv, web, false
		}
	}
	var pt plainTextError
	if errors.As(h.err, &pt) {
		srv.Err, srv.PlainOnly = because(ctx, pt, error.Error), errors.Is(pt, starttls.ErrNotOffered)
		srv.Away = errors.As(h.err, new(starttls.Away))
		return srv, web, false
	}
	s.tls.ClientCertRequired = h.clientCert && h.err != nil
	if h.conn != nil {
		s.greeted(ctx, h, &srv, web)
		return srv, web, true
	}

	// crypto/tls failed. Ask without cryptography: the server may only speak
	// SSL 3.0, or have a key that is too small.
	var last tlswire.Reply
	asked := isTimeout(h.err) && !slow(ctx)
	if asked {
		last.Outcome = tlswire.Silent
	}
	for _, v := range []uint16{tlswire.TLS12, tlswire.TLS13, tlswire.TLS10, tlswire.TLS11, tlswire.SSL30, tlswire.SSL20} {
		hello := s.hello(v)
		r, err := s.ask(ctx, hello)
		if slow(ctx) && (err != nil || r.Outcome == tlswire.Silent) {
			if last.Outcome != tlswire.Silent || !asked {
				srv.Err = i18n.T(errSlow.Error()) // an older version may still work
				return srv, web, false
			}
			break // silent so far, and there is no time left
		}
		if err != nil {
			srv.Err = dialError(err)
			continue
		}
		if v != tlswire.SSL20 { // its "no" says less than the ones before
			last, asked = r, true
		}
		if r.Outcome == tlswire.Accepted {
			if isTimeout(h.err) && r.Version >= tlswire.TLS10 {
				// It does answer, so the silence before was bad luck.
				if again := s.shake(ctx, s.addr, true); again.err == nil {
					s.greeted(ctx, again, &srv, web)
					return srv, web, true
				}
			}
			if s.database() {
				s.learn(v, r)
			}
			hello.Version = r.Version
			s.base = &hello
			s.tls.Negotiated, s.tls.NegotiatedCS = r.Version, r.Suite
			if r.Version <= tlswire.TLS12 && r.Group != 0 {
				s.tls.Curves12 = []uint16{r.Group}
			}
			chain := h.chain
			if len(chain.Certs) == 0 {
				chain = facts.ParseChain(r.Certificates)
			}
			hop := facts.Hop{URL: "https://" + s.hostPort("https", s.target.Port) + "/"}
			if isTimeout(h.err) {
				hop.Err, hop.NoConn = because(ctx, h.err, tlsError), true
				s.late = hop.Err
			} else {
				hop.Err, hop.OldTLS = tlsError(h.err), true
			}
			if chain.Leaf() == nil && chain.Bad == "" && s.late == "" {
				chain.Bad = tlsError(h.err)
			}
			if chain.Leaf() != nil || chain.Bad != "" {
				s.addChain(chain)
			}
			srv.Chain = chain
			if web != nil {
				web.Secure = []facts.Hop{hop}
			}
			return srv, web, true
		}
		if r.Outcome == tlswire.NotTLS {
			break
		}
	}
	switch last.Outcome {
	case tlswire.NotTLS:
		srv.Err = i18n.Tf("the server answers, but not with TLS (it sent %q)", last.Plain)
	case tlswire.Refused:
		srv.Err = i18n.Tf("the server refuses every TLS version (%s)", tlswire.AlertName(last.Alert))
	case tlswire.Silent:
		srv.Err, srv.Down = i18n.T("the port is open, but the server never answers a TLS handshake"), true
	default:
		srv.Err = i18n.T("the server closes the connection at the start of the TLS handshake")
	}
	return srv, web, false
}

// other makes contact with a further address: its certificate and its page.
func (s *session) other(ctx context.Context) facts.Server {
	srv := facts.Server{Addr: s.addr}
	start := time.Now()
	h := s.shake(ctx, s.addr, true)
	if h.err != nil && h.dialed && strings.Contains(h.err.Error(), "no application protocol") {
		h = s.shake(ctx, s.addr, false)
	}
	if h.err != nil && len(h.chain.Certs) == 0 {
		srv.Down = !h.dialed
		if srv.Down {
			srv.Err, srv.Silent = because(ctx, h.err, dialError), isTimeout(h.err)
		} else {
			srv.Err = because(ctx, h.err, tlsError)
		}
		return srv
	}
	srv.TLS = s.tls
	if h.conn == nil {
		srv.Chain, s.tls.ClientCertRequired = h.chain, h.clientCert
		s.addChain(h.chain)
		return srv
	}
	s.answered(time.Since(start))
	if s.page {
		srv.Web = &facts.Web{}
	}
	s.greeted(ctx, h, &srv, srv.Web)
	return srv
}

// few asks a further address what shows a forgotten server: the old versions
// and the weak ciphers it accepts. What such a server lacks stays open.
func (s *session) few(ctx context.Context) {
	what := i18n.T("TLS versions and ciphers")
	if s.database() {
		s.gaps = []facts.Gap{{What: what, Minor: true, Reason: i18n.T(fewer)}}
		return
	}
	rest := s.weakest(ctx, kinds)
	if len(s.gaps) == 0 {
		s.oldest(ctx, tlswire.TLS11)
	}
	for len(s.gaps) == 0 && len(rest) > 0 {
		rest = s.weakest(ctx, rest)
	}
	if s.drops > 2 && len(s.gaps) == 0 && !s.control(ctx) {
		s.gap(what, i18n.T("the server stopped answering while it was being checked, so a dropped connection may not have been a refusal"))
	}
	if len(s.gaps) > 0 { // one is enough
		s.gaps = []facts.Gap{{What: what, Reason: s.gaps[0].Reason}}
		for _, v := range []uint16{tlswire.TLS11, tlswire.TLS10, tlswire.SSL30} {
			if s.tls.Versions[v] == facts.NotAsked {
				s.setVersion(v, facts.Unknown)
			}
		}
	}
}

func (s *session) addChain(c facts.Chain) {
	s.mu.Lock()
	defer s.mu.Unlock()
	leaf := c.Leaf()
	for _, have := range s.tls.Chains {
		if l := have.Leaf(); l == nil && leaf == nil || l != nil && leaf != nil && sha256.Sum256(l.Raw) == sha256.Sum256(leaf.Raw) {
			return
		}
	}
	if leaf != nil || len(s.tls.Chains) == 0 {
		s.tls.Chains = append(s.tls.Chains, c)
	}
}

func (s *session) gap(what, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.gaps, func(g facts.Gap) bool { return g.What == what }) {
		return
	}
	s.gaps = append(s.gaps, facts.Gap{What: what, Reason: reason})
}

func (s *session) hostPort(scheme string, port int) string {
	host := s.target.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if scheme == "https" && port == 443 || scheme == "http" && port == 80 {
		return host
	}
	return host + ":" + strconv.Itoa(port)
}

// isErrno compares the system's error number; Windows has its own.
func isErrno(err error, unix syscall.Errno, windows int) bool {
	var no syscall.Errno
	return errors.As(err, &no) && (no == unix || runtime.GOOS == "windows" && int(no) == windows)
}

func isRefused(err error) bool { return isErrno(err, syscall.ECONNREFUSED, 10061) }

func isReset(err error) bool {
	return isErrno(err, syscall.ECONNRESET, 10054) || isErrno(err, syscall.ECONNABORTED, 10053)
}

var (
	refused  = i18n.N("the connection was refused; nothing listens on this port")
	timedOut = i18n.N("the connection timed out")
)

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded)
}

// dialError says in plain words why there is no connection.
func dialError(err error) string {
	switch {
	case isRefused(err):
		return i18n.T(refused)
	case isTimeout(err):
		return i18n.T(timedOut)
	case errors.Is(err, context.Canceled):
		return i18n.T("the run was interrupted")
	case errors.Is(err, errSpent):
		return i18n.T(errSpent.Error())
	case isErrno(err, syscall.ENETUNREACH, 10051), isErrno(err, syscall.EHOSTUNREACH, 10065):
		return i18n.T("there is no route to this address")
	}
	return inner(err)
}

// inner drops the addresses and the name of the system call from an error.
func inner(err error) string {
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Err != nil {
		err = oe.Err
	}
	var se *os.SyscallError
	if errors.As(err, &se) {
		err = se.Err
	}
	return strings.TrimSuffix(err.Error(), ".")
}

// tlsError shortens an error of crypto/tls.
func tlsError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, io.EOF) || isReset(err) {
		return i18n.T("the server closed the connection during the handshake")
	}
	if isTimeout(err) {
		return i18n.T("the server did not finish the handshake in time")
	}
	return strings.TrimPrefix(strings.TrimPrefix(inner(err), "remote error: "), "tls: ")
}
