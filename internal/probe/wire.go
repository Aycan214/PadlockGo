package probe

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"slices"
	"strings"
	"time"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

// commonSuites are the TLS 1.0–1.2 suites that real servers use, weak ones
// included. Some old servers fail on a hello with more than 128 suites, so
// the exotic ones are asked about separately.
var commonSuites, exoticSuites = func() (common, exotic []uint16) {
	for _, id := range append(tlswire.OtherSuites(), tlswire.WeakSuites()...) {
		s := tlswire.Lookup(id)
		usual := s.Auth == "RSA" || s.Auth == "ECDSA" && s.Kx == "ECDHE" || s.Auth == "anon"
		switch s.Enc {
		case "AES", "CHACHA20", "3DES", "RC4", "CAMELLIA", "DES", "RC2", "NULL", "SEED":
		default:
			usual = false
		}
		if usual && s.Kx != "DH" && s.Kx != "ECDH" {
			common = append(common, id)
		} else {
			exotic = append(exotic, id)
		}
	}
	return common, exotic
}()

// hello offers version with every common suite.
func (s *session) hello(version uint16) tlswire.Hello {
	h := tlswire.Hello{Version: version, ServerName: s.sni()}
	switch version {
	case tlswire.TLS13:
		h.Suites, h.Groups = tlswire.Suites13, tlswire.Groups13()
	case tlswire.SSL30:
		h.Suites = commonSuites
		h.Compression = true
	default:
		h.Suites, h.Groups = commonSuites, tlswire.Groups12()
		h.Compression = true
	}
	return h
}

func (s *session) ask(ctx context.Context, h tlswire.Hello) (tlswire.Reply, error) {
	c, err := s.dial(ctx, s.addr, s.target.Port, false)
	if err != nil {
		return tlswire.Reply{}, err
	}
	defer c.Close()
	start := time.Now()
	end := s.until(ctx)
	if early := start.Add(s.wait()); early.Before(end) {
		end = early
	}
	r, err := tlswire.Ask(c, h, end)
	if err == nil && r.Outcome != tlswire.Silent {
		s.answered(time.Since(start))
	}
	return r, err
}

func (s *session) answered(took time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.took = max(s.took, took)
}

// wait is how long to wait for the answer to a hello: far longer than the
// server ever needed before, if it answered before.
func (s *session) wait() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.took == 0 {
		return s.Timeout
	}
	return max(s.patience, 10*s.took)
}

// control repeats a hello that worked before. If the server still accepts it,
// a dropped connection meant "no"; if not, nothing can be concluded.
func (s *session) control(ctx context.Context) bool {
	s.mu.Lock()
	base := s.base
	s.mu.Unlock()
	if base == nil {
		return false
	}
	r, err := s.ask(ctx, *base)
	return err == nil && r.Outcome == tlswire.Accepted
}

// offer asks one question and settles an unclear answer. reason explains
// Unknown.
func (s *session) offer(ctx context.Context, h tlswire.Hello) (r tlswire.Reply, state facts.State, reason string) {
	if int(s.conns.Load()) >= s.most {
		return r, facts.Unknown, i18n.T(errSpent.Error())
	}
	silent := false
	for try := range 2 {
		if ctx.Err() != nil {
			break
		}
		if try > 0 {
			select { // give a rate limit time to pass
			case <-time.After(time.Second):
			case <-ctx.Done():
			}
		}
		var err error
		if r, err = s.ask(ctx, h); err != nil {
			reason = dialError(err)
			continue
		}
		switch r.Outcome {
		case tlswire.Accepted:
			s.mu.Lock()
			if s.base == nil {
				s.base = &h
			}
			s.mu.Unlock()
			return r, facts.Yes, ""
		case tlswire.Refused, tlswire.NotTLS:
			return r, facts.No, ""
		}
		if r.Outcome == tlswire.Silent && !silent {
			silent = true // an answer can get lost; twice in a row it means something
			reason = i18n.T("the server stopped answering while it was being checked")
			continue
		}
		s.mu.Lock()
		usual := s.drops >= 2
		s.mu.Unlock()
		// Once the server has shown twice that it says no by hanging up, one
		// more control at the end of the check is enough.
		if usual && r.Outcome == tlswire.Dropped || s.control(ctx) {
			s.mu.Lock()
			s.drops++
			s.mu.Unlock()
			return r, facts.No, ""
		}
		reason = i18n.T("the server stopped answering while it was being checked")
	}
	switch {
	case slow(ctx):
		reason = i18n.T(errSlow.Error())
	case ctx.Err() != nil:
		reason = i18n.T("the run was interrupted")
	}
	return r, facts.Unknown, reason
}

// modern asks about TLS 1.3: each round names the server's preferred suite
// and group among those it has not named yet.
func (s *session) modern(ctx context.Context) {
	suites, groups := slices.Clone(tlswire.Suites13), tlswire.Groups13()
	var gotSuites, gotGroups []uint16
	doneSuites, doneGroups := false, false
	for !doneSuites || !doneGroups {
		h := s.hello(tlswire.TLS13)
		if !doneSuites {
			h.Suites = suites
		}
		if !doneGroups {
			h.Groups = groups
		}
		r, state, reason := s.offer(ctx, h)
		if state == facts.Unknown {
			s.gap("TLS 1.3", reason)
			if len(gotSuites) == 0 {
				s.setVersion(tlswire.TLS13, facts.Unknown)
			}
			break
		}
		if state == facts.No || r.Version != tlswire.TLS13 {
			switch {
			case len(gotSuites) == 0:
				s.setVersion(tlswire.TLS13, facts.No)
				return
			case !doneSuites && !doneGroups:
				// One of the two lists is used up; most servers have fewer
				// suites than groups, so check the groups alone first.
				doneSuites = true
				h := s.hello(tlswire.TLS13)
				h.Suites = suites
				if r, state, _ := s.offer(ctx, h); state == facts.Yes && slices.Contains(suites, r.Suite) {
					doneSuites, doneGroups = false, true
					gotSuites = append(gotSuites, r.Suite)
					suites = without(suites, r.Suite)
				}
			case !doneSuites:
				doneSuites = true
			default:
				doneGroups = true
			}
			continue
		}
		s.setVersion(tlswire.TLS13, facts.Yes)
		fresh := false
		if !doneSuites && slices.Contains(suites, r.Suite) {
			gotSuites, suites, fresh = append(gotSuites, r.Suite), without(suites, r.Suite), true
		}
		if !doneGroups && slices.Contains(groups, r.Group) {
			gotGroups, groups, fresh = append(gotGroups, r.Group), without(groups, r.Group), true
		}
		doneSuites = doneSuites || len(suites) == 0
		doneGroups = doneGroups || len(groups) == 0
		if !fresh {
			// It named something that was not offered; asking on would loop.
			s.gap(i18n.T("TLS 1.3 groups"), i18n.T("the server does not follow the TLS 1.3 negotiation"))
			break
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tls.Suites[tlswire.TLS13], s.tls.Groups = gotSuites, gotGroups
	for _, g := range gotGroups {
		if tlswire.LookupGroup(g).PostQuantum {
			s.tls.PostQuantum = facts.Yes
		}
	}
	if s.tls.PostQuantum != facts.Yes {
		s.tls.PostQuantum = facts.No
		if !doneGroups {
			s.tls.PostQuantum = facts.Unknown
		}
	}
}

// weakSuites are the suites a finding may be about, and the exotic ones;
// strongSuites are the rest.
var weakSuites, strongSuites = func() (weak, strong []uint16) {
	for _, id := range commonSuites {
		if c := tlswire.Lookup(id); c.Broken() || c.Enc == "3DES" {
			weak = append(weak, id)
		} else {
			strong = append(strong, id)
		}
	}
	return append(weak, exoticSuites...), strong
}()

// legacy asks about TLS 1.2 and older. The questions that matter most come
// first, in case the server is slow: the versions, then the weak suites, then
// the rest of the list.
func (s *session) legacy(ctx context.Context) {
	var accepted, asked []uint16
	var picked uint16
	known := map[uint16]bool{}
	first := map[uint16]uint16{}
	for _, v := range []uint16{tlswire.TLS12, tlswire.TLS11, tlswire.TLS10, tlswire.SSL30} {
		h := s.hello(v)
		narrow := s.narrow(v)
		if narrow != nil {
			// Many servers follow the order of the client, so the ciphers
			// that need a curve come first.
			h.Groups, h.Suites = narrow, slices.Clone(h.Suites)
			slices.SortStableFunc(h.Suites, func(a, b uint16) int { return cmp.Compare(curveLast(a), curveLast(b)) })
		}
		r, state, reason := s.offer(ctx, h)
		if state == facts.Yes && r.Version != v {
			state = facts.No // it answered with an older version
		}
		if narrow != nil && state != facts.Unknown {
			if state == facts.No || tlswire.Lookup(r.Suite).Kx != "ECDHE" {
				s.mu.Lock()
				s.tls.Refused12 = narrow
				s.mu.Unlock()
			}
			if state == facts.No {
				// No P-256, and nothing without a curve either. That the
				// server speaks this version is known from the start.
				s.setVersion(v, facts.Yes)
				accepted, first[v] = append(accepted, v), s.tls.NegotiatedCS
				continue
			}
		}
		s.setVersion(v, state)
		switch state {
		case facts.Unknown:
			s.gap(tlswire.VersionName(v), reason)
		case facts.Yes:
			s.note(r)
			accepted, first[v] = append(accepted, v), r.Suite
			if len(accepted) == 1 {
				asked, picked = h.Suites, r.Suite
			}
		}
	}
	add := func(v uint16, rest []uint16) {
		s.mu.Lock()
		found := s.tls.Suites[v]
		if len(found) == 0 {
			found = []uint16{first[v]}
			if len(s.tls.Refused12) > 0 && v == s.tls.Negotiated && first[v] != s.tls.NegotiatedCS {
				// This answer was only its choice without the curve it knows.
				found = []uint16{s.tls.NegotiatedCS, first[v]}
			}
		}
		s.mu.Unlock()
		// What a newer version accepted already says nothing new.
		rest = slices.DeleteFunc(slices.Clone(rest), func(id uint16) bool { return known[id] || slices.Contains(found, id) })
		found = s.enumerate(ctx, v, found, rest)
		// SSL 3.0 can't name the site, so its answer may be about another one.
		for _, id := range found {
			known[id] = known[id] || v != tlswire.SSL30
		}
		s.mu.Lock()
		s.tls.Suites[v] = found
		s.mu.Unlock()
	}
	for _, v := range accepted {
		add(v, weakSuites)
	}
	_, state, reason := s.offer(ctx, tlswire.Hello{Version: tlswire.SSL20})
	s.setVersion(tlswire.SSL20, state)
	if state == facts.Unknown {
		s.gap(tlswire.VersionName(tlswire.SSL20), reason)
	}
	if len(accepted) > 0 {
		// The complete list, once: the versions of a server share it.
		add(accepted[0], strongSuites)
		s.order(accepted[0], asked, picked)
	}
}

// order finds out who chooses the cipher, from what was picked when they were
// offered in the order asked.
func (s *session) order(v uint16, asked []uint16, picked uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tls
	refused := len(t.Refused12) > 0
	at := slices.Index(asked, picked)
	passed := func(id uint16) bool {
		i := slices.Index(asked, id)
		return i >= 0 && i < at && !(refused && tlswire.Lookup(id).Kx == "ECDHE")
	}
	switch {
	case at < 0:
	case slices.ContainsFunc(t.Suites[v], passed):
		t.OwnOrder = facts.Yes // it passed over one that came earlier
	case t.Negotiated == v && t.NegotiatedCS != picked && slices.Contains(allSuites, picked) && !refused:
		t.OwnOrder = facts.No // for crypto/tls, with another order, it picked another
	}
}

// narrow is what to offer in place of all curves when the server is known to
// speak this version and named another curve than P-256 so far: the ones it
// did not name. Every program knows P-256, so whether the server takes it
// decides who can connect. In TLS 1.3 servers show their whole list anyway.
func (s *session) narrow(v uint16) []uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tls
	if t.Negotiated != v || len(t.Curves12) == 0 || slices.Contains(t.Curves12, p256) || !slices.Contains(commonSuites, t.NegotiatedCS) {
		return nil
	}
	for _, c := range t.Chains {
		// A server only shows an ECDSA certificate if its curve is offered.
		if leaf := c.Leaf(); leaf == nil {
			return nil
		} else if key, ok := leaf.PublicKey.(*ecdsa.PublicKey); ok && slices.Contains(t.Curves12, curveID(key.Curve)) {
			return nil
		}
	}
	rest := slices.DeleteFunc(tlswire.Groups12(), func(id uint16) bool { return id == p256 || slices.Contains(t.Curves12, id) })
	return append([]uint16{p256}, rest...)
}

const p256 = 0x0017

func curveID(c elliptic.Curve) uint16 {
	return map[elliptic.Curve]uint16{elliptic.P256(): p256, elliptic.P384(): 0x0018, elliptic.P521(): 0x0019}[c]
}

func curveLast(id uint16) int {
	if tlswire.Lookup(id).Kx == "ECDHE" {
		return 0
	}
	return 1
}

// learn draws the conclusions from one answer to a hello that offered every
// suite: a server picks the newest version it knows.
func (s *session) learn(offered uint16, r tlswire.Reply) {
	for v := offered; v > r.Version && v >= tlswire.SSL30; v-- {
		s.setVersion(v, facts.No)
	}
	s.setVersion(r.Version, facts.Yes)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.tls.Suites[r.Version], r.Suite) {
		s.tls.Suites[r.Version] = append(s.tls.Suites[r.Version], r.Suite)
	}
}

// weakKind groups the suites that one finding is about, "" if there is none.
func weakKind(id uint16) string {
	c := tlswire.Lookup(id)
	switch {
	case c.Broken() && c.Auth == "anon":
		return "1 anon"
	case c.Broken() && c.Export:
		return "2 export"
	case c.Broken(), c.Enc == "3DES":
		return "3 " + c.Enc
	case !c.ForwardSecret():
		return "4 static"
	case c.Kx == "DHE":
		return "5 dhe"
	}
	return ""
}

// kinds are the suites of weakKind, the worst first: many servers follow the
// order of the client.
var kinds = func() []uint16 {
	out := slices.DeleteFunc(append(slices.Clone(weakSuites), strongSuites...), func(id uint16) bool { return weakKind(id) == "" })
	slices.SortStableFunc(out, func(a, b uint16) int { return strings.Compare(weakKind(a), weakKind(b)) })
	return out
}()

// weakest offers rest, all of them weak, and returns what remains to be asked
// about: nothing after a clear no.
func (s *session) weakest(ctx context.Context, rest []uint16) []uint16 {
	h := s.hello(tlswire.TLS12)
	h.Suites = rest
	r, state, reason := s.offer(ctx, h)
	switch {
	case state == facts.Unknown:
		s.gap(i18n.T("weak ciphers"), reason)
		return nil
	case state == facts.No:
		return nil
	case !slices.Contains(rest, r.Suite):
		s.gap(i18n.T("weak ciphers"), i18n.T("the server picks ciphers that were not offered"))
		return nil
	}
	s.note(r)
	s.learn(r.Version, r)
	return slices.DeleteFunc(slices.Clone(rest), func(id uint16) bool { return weakKind(id) == weakKind(r.Suite) })
}

// oldest finds the versions from v down, until the server says no: such a
// hello leaves it every older one as well.
func (s *session) oldest(ctx context.Context, v uint16) {
	t := s.tls
	for v >= tlswire.SSL30 {
		if st := t.Versions[v]; st == facts.Yes || st == facts.No {
			v--
			continue
		}
		if v == tlswire.SSL30 && s.database() && s.left(databaseAim) <= 0 {
			break // no build of these servers has it
		}
		r, state, reason := s.offer(ctx, s.hello(v))
		if state == facts.Unknown {
			for ; v >= tlswire.SSL30; v-- {
				if t.Versions[v] == facts.NotAsked {
					s.setVersion(v, facts.Unknown)
					if v != tlswire.SSL30 || !s.database() {
						s.gap(tlswire.VersionName(v), reason)
					}
				}
			}
			break
		}
		if state == facts.No {
			for ; v >= tlswire.SSL30; v-- {
				s.setVersion(v, facts.No)
			}
			break
		}
		s.note(r)
		s.learn(v, r)
	}
}

var fewer = i18n.N("MySQL and MariaDB count connections without a login, so PadlockGo opened only a few")

// sparse gets the versions and one suite of every weak kind out of a server
// that must see only a few connections. Its questions offer a lot at a time.
func (s *session) sparse(ctx context.Context) {
	t := s.tls
	t.Partial = true
	skip := func(what string) {
		s.gaps = append(s.gaps, facts.Gap{What: what, Minor: true, Reason: i18n.T(fewer)})
	}
	skip(i18n.T("the complete list of ciphers and groups"))
	rest := s.weakest(ctx, kinds) // a clear no answers it all

	if t.Versions[tlswire.TLS13] == facts.NotAsked { // the first handshake failed
		r, state, reason := s.offer(ctx, s.hello(tlswire.TLS13))
		s.setVersion(tlswire.TLS13, state)
		if state == facts.Yes {
			s.learn(tlswire.TLS13, r)
		} else if state == facts.Unknown {
			s.gap(tlswire.VersionName(tlswire.TLS13), reason)
		}
	}
	s.oldest(ctx, tlswire.TLS12)
	for len(rest) > 0 {
		rest = s.weakest(ctx, rest)
	}

	if t.Versions[tlswire.TLS13] == facts.Yes && t.PostQuantum != facts.Yes && s.left(databaseAim) > 0 {
		h := s.hello(tlswire.TLS13)
		h.Groups = slices.DeleteFunc(slices.Clone(h.Groups), func(id uint16) bool { return !tlswire.LookupGroup(id).PostQuantum })
		if _, state, _ := s.offer(ctx, h); state != facts.Unknown {
			t.PostQuantum = state
		}
	}
	if t.Versions[tlswire.TLS13] == facts.Yes && t.PostQuantum != facts.Yes && t.PostQuantum != facts.No {
		skip(i18n.T("post-quantum key exchange"))
	}
}

// enumerate removes what the server picks until it refuses the rest.
func (s *session) enumerate(ctx context.Context, version uint16, found, rest []uint16) []uint16 {
	for len(rest) > 0 {
		h := s.hello(version)
		h.Suites = rest
		r, state, reason := s.offer(ctx, h)
		switch {
		case state == facts.Unknown:
			s.gap(i18n.Tf("%s ciphers", tlswire.VersionName(version)), reason)
			return found
		case state == facts.No, r.Version != version:
			return found
		case !slices.Contains(rest, r.Suite):
			s.gap(i18n.Tf("%s ciphers", tlswire.VersionName(version)), i18n.T("the server picks ciphers that were not offered"))
			return found
		}
		s.note(r)
		found = append(found, r.Suite)
		rest = without(rest, r.Suite)
	}
	return found
}

// note keeps what a TLS 1.2 (or older) answer shows besides the suite.
func (s *session) note(r tlswire.Reply) {
	s.mu.Lock()
	known := len(s.tls.Chains) > 0
	s.mu.Unlock()
	// SSL 3.0 can't carry the host name, so a server with several sites
	// answers with the certificate of another one.
	if len(r.Certificates) > 0 && !(known && r.Version == tlswire.SSL30) {
		s.addChain(facts.ParseChain(r.Certificates))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tls
	if r.Compression != 0 {
		t.Compression = facts.Yes
	} else if t.Compression == facts.NotAsked {
		t.Compression = facts.No
	}
	if r.SecureRenegotiation {
		if t.SecureReneg == facts.NotAsked {
			t.SecureReneg = facts.Yes
		}
	} else {
		t.SecureReneg = facts.No
	}
	if r.DHBits > 0 && (t.DHBits == 0 || r.DHBits < t.DHBits) {
		t.DHBits, t.DHPrime = r.DHBits, r.DHPrime
	}
	if r.Group != 0 && !slices.Contains(t.Curves12, r.Group) {
		t.Curves12 = append(t.Curves12, r.Group)
	}
	t.NameWarning = t.NameWarning || r.NameWarning
}

func (s *session) setVersion(v uint16, state facts.State) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tls.Versions[v] != facts.Yes {
		s.tls.Versions[v] = state
	}
}

func without(list []uint16, id uint16) []uint16 {
	return slices.DeleteFunc(slices.Clone(list), func(x uint16) bool { return x == id })
}
