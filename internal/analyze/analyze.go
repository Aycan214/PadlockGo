// Package analyze runs a check from start to end: find the hosts, look at
// each one, complete the chains, apply the rules and write the report.
package analyze

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Aycan214/padlockgo/internal/ari"
	"github.com/Aycan214/padlockgo/internal/certfile"
	"github.com/Aycan214/padlockgo/internal/ct"
	"github.com/Aycan214/padlockgo/internal/data"
	"github.com/Aycan214/padlockgo/internal/discover"
	"github.com/Aycan214/padlockgo/internal/dnsq"
	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/netguard"
	"github.com/Aycan214/padlockgo/internal/probe"
	"github.com/Aycan214/padlockgo/internal/revoke"
	"github.com/Aycan214/padlockgo/internal/rules"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/trust"
	"github.com/Aycan214/padlockgo/internal/version"
)

// foundPort is where hosts that nobody named are checked; tests change it.
var foundPort = 443

// Options says what to check and how.
type Options struct {
	// Name is the target as the report shows it.
	Name    string
	Targets []facts.Target
	// Domains are looked up in the public logs.
	Domains []string
	// Files are certificate files to check instead of servers.
	Files []certfile.File

	MaxHosts    int
	StrictHosts bool
	CAs         []*x509.Certificate
	At          time.Time
	Policy      string
	Timeout     time.Duration
	// HostTimeout is the time for one server; six times Timeout if zero.
	HostTimeout time.Duration
	Concurrency int
	// Offline asks nobody but the servers themselves.
	Offline  bool
	Resolver string
	// Only and Skip hold rule IDs, categories, or prefixes with "*".
	Only, Skip []string

	// Progress is told about every step.
	Progress func(Step)

	// The rest is replaced in tests.
	Data     *data.Bundle
	Prober   *probe.Prober
	DNS      Resolver
	Get      func(ctx context.Context, url string, limit int64) ([]byte, error)
	Discover func(ctx context.Context, domain string, now time.Time) *discover.Result
	Now      func() time.Time
}

// Resolver looks up what the operating system can't.
type Resolver interface {
	CAA(ctx context.Context, host string) ([]facts.CAA, string, error)
	CNAME(ctx context.Context, host string) (chain []string, missing bool, err error)
	Exists(ctx context.Context, host string) (bool, error)
}

// Step is a progress message.
type Step struct {
	// Stage is "discover", "start", "check" (a server is finished) or "done".
	Stage       string
	Host        string
	Done, Total int
}

// UserAgent is sent with every HTTP request.
func UserAgent() string { return "padlockgo/" + version.String() }

// Rules lists the rule catalog.
func Rules() []scanner.Rule { return rules.Catalog }

func (o *Options) defaults() error {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 8
	}
	if o.MaxHosts <= 0 {
		o.MaxHosts = 100
	}
	if o.Progress == nil {
		o.Progress = func(Step) {}
	}
	if o.Data == nil {
		b, err := data.Load()
		if err != nil {
			return err
		}
		o.Data = b
	}
	if o.Prober == nil {
		o.Prober = probe.New(o.Timeout, UserAgent())
	}
	if o.HostTimeout > 0 {
		o.Prober.Budget = o.HostTimeout
	}
	if o.DNS == nil {
		o.DNS = dnsq.New(o.Resolver, o.Timeout, UserAgent())
	}
	if o.Get == nil {
		f := netguard.NewFetcher(30*time.Second, UserAgent())
		o.Get = func(ctx context.Context, url string, limit int64) ([]byte, error) {
			b, _, err := f.Get(ctx, url, limit)
			var st *netguard.StatusError
			if err != nil && !errors.As(err, &st) && !errors.Is(err, netguard.ErrPrivate) && ctx.Err() == nil {
				b, _, err = f.Get(ctx, url, limit) // one retry for a lost connection
			}
			return b, err
		}
	}
	if o.Discover == nil {
		o.Discover = discover.New(UserAgent()).Domain
	}
	return nil
}

// run holds the state of one check.
type run struct {
	*Options
	now    time.Time
	today  time.Time
	trust  *trust.Engine
	revoke *revoke.Checker
	rep    *scanner.Report

	mu     sync.Mutex
	hosts  []*rules.Host
	chains map[string]*chainOnce
	issued []facts.Issued
	// wildcard holds the domains where every name resolves.
	wildcard map[string]bool
	caaGaps  map[string]bool
}

type chainOnce struct {
	once  sync.Once
	chain rules.Chain
}

// Run checks everything in o. An error means that nothing could start; what
// went wrong with a single server is part of the report.
func Run(ctx context.Context, o Options) (*scanner.Report, error) {
	if err := o.defaults(); err != nil {
		return nil, err
	}
	start := o.Now()
	r := &run{Options: &o, now: start, today: start, chains: map[string]*chainOnce{}, wildcard: map[string]bool{}, caaGaps: map[string]bool{}}
	if !o.At.IsZero() {
		r.now = o.At
	}
	r.trust = trust.New(o.Data, o.CAs, data.Events())
	r.revoke = &revoke.Checker{Get: revoke.Getter(o.Get)}
	source := "built-in"
	if o.Data.FromCache {
		source = "padlockgo update"
	}
	r.rep = &scanner.Report{
		Target: o.Name, StartedAt: start, At: o.At, Rules: slices.Clone(rules.Catalog),
		Data: scanner.DataInfo{BuiltAt: o.Data.BuiltAt, AgeDays: int(o.Data.Age(start).Hours() / 24), Source: source},
	}

	for _, f := range o.Files {
		r.file(ctx, f)
	}
	targets := r.discover(ctx)
	r.check(ctx, targets)
	if len(o.Domains) > 0 && ctx.Err() == nil {
		// The certificates may name hosts that the logs did not show.
		r.check(ctx, r.fromCertificates(targets))
	}
	slices.SortStableFunc(r.hosts, func(a, b *rules.Host) int {
		return cmp.Or(cmp.Compare(b2i(a.Target.Origin != facts.Given), b2i(b.Target.Origin != facts.Given)), cmp.Compare(a.Target.Host, b.Target.Host), cmp.Compare(a.Target.Port, b.Target.Port))
	})

	found := rules.Run(&rules.Input{Now: r.now, Today: r.today, Data: o.Data, Events: data.Events(), Hosts: r.hosts, Policy: o.Policy})
	r.rep.Findings = slices.DeleteFunc(found, func(f scanner.Finding) bool { return !r.selected(f.RuleID) })
	r.coverage()
	r.checks()
	r.notes()
	r.rep.Interrupted = ctx.Err() != nil
	r.rep.FinishedAt = o.Now()
	r.rep.Finish()
	o.Progress(Step{Stage: "done", Done: len(r.hosts), Total: len(r.hosts)})
	return r.rep, nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Matches reports whether id is meant by a pattern: a rule ID, a category, or
// a prefix ending in "*".
func Matches(pattern, id string) bool {
	if p, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(id, p)
	}
	return pattern == id || strings.HasPrefix(id, pattern+".")
}

func (r *run) selected(id string) bool {
	match := func(list []string) bool {
		return slices.ContainsFunc(list, func(p string) bool { return Matches(p, id) })
	}
	return (len(r.Only) == 0 || match(r.Only)) && !match(r.Skip)
}

// category reports whether any rule of c is selected.
func (r *run) category(c scanner.Category) bool {
	return slices.ContainsFunc(rules.Catalog, func(x scanner.Rule) bool { return x.Category == c && r.selected(x.ID) })
}

// discover returns the servers to check: the given ones, then those of the
// domains.
func (r *run) discover(ctx context.Context) []facts.Target {
	targets := slices.Clone(r.Targets)
	have := map[string]bool{}
	for _, t := range targets {
		have[t.URL()] = true
	}
	var found []facts.Target
	outside := map[string]bool{}
	for i, d := range r.Domains {
		if ctx.Err() != nil {
			break
		}
		if r.Offline {
			r.rep.Coverage.Sources = append(r.rep.Coverage.Sources, scanner.Source{Name: "Certificate Transparency", Status: "off", Note: "--offline"})
			break
		}
		r.Progress(Step{Stage: "discover", Host: d, Done: i, Total: len(r.Domains)})
		res := r.Discover(ctx, d, r.today)
		for _, s := range res.Sources {
			r.rep.Coverage.Sources = append(r.rep.Coverage.Sources, scanner.Source{Name: s.Name, Status: s.Status, Names: s.Names, Note: i18n.T(s.Note)})
		}
		if !res.OK() && ctx.Err() == nil {
			var why []string
			for _, s := range res.Sources {
				why = append(why, s.Name+": "+i18n.T(s.Note))
			}
			r.gap(scanner.NotChecked{Host: d, URL: "https://" + d, What: i18n.T("finding hosts"), Status: "failed", Reason: strings.Join(why, "; "),
				Fix: i18n.T("Try again later, set PADLOCKGO_CERTSPOTTER_TOKEN, or list the hosts in a file and pass it with --hosts-file."), Counts: true})
		}
		r.issued = append(r.issued, res.Issued...)
		r.rep.Coverage.Wildcards = append(r.rep.Coverage.Wildcards, res.Wildcards...)
		for _, o := range res.Outside {
			outside[o] = true
		}
		for _, h := range res.Hosts {
			found = append(found, facts.Target{Scheme: "https", Host: h, Port: foundPort, Origin: facts.FromCT})
		}
		if www := "www." + d; !slices.Contains(res.Hosts, www) {
			found = append(found, facts.Target{Scheme: "https", Host: www, Port: foundPort, Origin: facts.FromGuess})
		}
		// If any name resolves, a host from the logs may be long gone.
		if ok, err := r.DNS.Exists(ctx, "padlockgo-"+strings.ToLower(rand.Text())[:12]+"."+d); err == nil && ok {
			r.wildcard[d] = true
		}
	}
	for o := range outside {
		r.rep.Coverage.Outside = append(r.rep.Coverage.Outside, o)
	}
	slices.Sort(r.rep.Coverage.Outside)

	// The hosts closest to the domain come first if there are too many.
	slices.SortStableFunc(found, func(a, b facts.Target) int {
		return cmp.Or(cmp.Compare(strings.Count(a.Host, "."), strings.Count(b.Host, ".")), cmp.Compare(a.Host, b.Host))
	})
	left := 0
	for _, t := range found {
		if have[t.URL()] {
			continue
		}
		have[t.URL()] = true
		if len(targets) >= r.MaxHosts {
			left++
			continue
		}
		targets = append(targets, t)
	}
	if left > 0 {
		r.gap(scanner.NotChecked{Host: r.Name, What: i18n.T("more hosts"), Status: "limit", Reason: i18n.Tf("%d more host(s) were found than --max-hosts %d allows", left, r.MaxHosts),
			Fix: i18n.Tf("Run again with --max-hosts %d.", left+len(targets)), Counts: true})
	}
	return targets
}

// fromCertificates finds hosts of the domains that only the served
// certificates name.
func (r *run) fromCertificates(known []facts.Target) []facts.Target {
	have := map[string]bool{}
	for _, t := range known {
		have[t.Host] = true
	}
	for _, i := range r.issued {
		for _, n := range i.Names {
			have[strings.ToLower(n)] = true // decided on already
		}
	}
	var out []facts.Target
	for _, h := range r.hosts {
		for _, c := range h.AllChains() {
			if c.Leaf() == nil {
				continue
			}
			for _, n := range c.Leaf().DNSNames {
				name, ok := discover.Host(n)
				if !ok || have[name] || !slices.ContainsFunc(r.Domains, func(d string) bool { return discover.Under(name, d) }) {
					continue
				}
				have[name] = true
				if len(known)+len(out) < r.MaxHosts {
					out = append(out, facts.Target{Scheme: "https", Host: name, Port: foundPort, Origin: facts.FromSAN})
				}
			}
		}
	}
	return out
}

// check looks at all targets, a few at a time.
func (r *run) check(ctx context.Context, targets []facts.Target) {
	slots := make(chan struct{}, r.Concurrency)
	var wg sync.WaitGroup
	done := 0
	for _, t := range targets {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			r.mu.Lock()
			r.Progress(Step{Stage: "start", Host: t.Host, Done: done, Total: len(targets)})
			r.mu.Unlock()
			h := r.host(ctx, t)
			r.mu.Lock()
			defer r.mu.Unlock()
			done++
			r.hosts = append(r.hosts, h)
			r.Progress(Step{Stage: "check", Host: t.Host, Done: done, Total: len(targets)})
		})
	}
	wg.Wait()
}

func (r *run) host(ctx context.Context, t facts.Target) *rules.Host {
	start := time.Now()
	h := &rules.Host{Endpoint: r.Prober.Endpoint(ctx, t)}
	// The CA's servers and the DNS get what is left of the time.
	ctx, cancel := context.WithTimeout(ctx, max(20*time.Second, r.Prober.Budget-time.Since(start)))
	defer cancel()
	for d := range r.wildcard {
		h.WildcardDNS = h.WildcardDNS || discover.Under(t.Host, d)
	}
	_, err := netip.ParseAddr(t.Host)
	public := err != nil && strings.Contains(t.Host, ".") // a name that public DNS may know
	if h.TLS != nil {
		h.Chains = r.all(ctx, h.TLS)
		h.Newer = rules.Newest(r.issued, t.Host)
		for _, s := range h.Servers {
			if s.TLS == nil {
				continue // the examined address, or no answer
			}
			h.Others = append(h.Others, &rules.Host{
				Endpoint: &facts.Endpoint{Target: t, Status: facts.StatusOK, Addresses: []netip.Addr{s.Addr}, Servers: []facts.Server{s}, TLS: s.TLS, Web: s.Web, Gaps: s.Gaps},
				Chains:   r.all(ctx, s.TLS),
			})
		}
	}
	if r.Offline || !public || ctx.Err() != nil {
		return h
	}
	switch h.Status {
	case facts.StatusOK:
		h.DNS = r.caa(ctx, h)
	case facts.StatusNoDNS:
		if chain, missing, err := r.DNS.CNAME(ctx, t.Host); err == nil && missing && len(chain) > 0 {
			h.DNS = &facts.DNS{CNAMEs: chain, DanglingCNAME: chain[len(chain)-1]}
		}
	}
	return h
}

// all examines every chain that one address sent.
func (r *run) all(ctx context.Context, t *facts.TLS) []rules.Chain {
	var out []rules.Chain
	for i, c := range t.Chains {
		ch := r.chain(ctx, c)
		if i == 0 && len(t.SCTs) > 0 && ch.Leaf() != nil && ch.Full.Known() {
			// A server may also send the timestamps in the handshake.
			ch.SCTs, _ = ct.Collect(ch.Leaf(), ch.Issuer, t.SCTs, r.Data.Logs)
			ch.ChromeCT, ch.AppleCT = ct.Check(ch.Leaf(), ch.SCTs, r.today)
		}
		out = append(out, ch)
	}
	return out
}

func (r *run) caa(ctx context.Context, h *rules.Host) *facts.DNS {
	d := &facts.DNS{}
	if !r.selected("dns.no-caa") && !r.selected("dns.caa-invalid") && !r.selected("renewal.caa-blocks") {
		return d
	}
	// Names that don't exist publicly (split DNS) have no CAA to judge.
	if len(h.Chains) > 0 && !h.Chains[0].Full.Known() {
		return d
	}
	recs, at, err := r.DNS.CAA(ctx, h.Target.Host)
	d.CAA, d.CAADomain = recs, at
	switch {
	case errors.Is(err, dnsq.ErrBadCAA):
		d.CAAError = dnsq.ErrBadCAA.Error()
	case err != nil:
		d.CAAState = facts.Unknown
		r.mu.Lock()
		seen := r.caaGaps[at]
		r.caaGaps[at] = true
		r.mu.Unlock()
		if !seen && !errors.Is(ctx.Err(), context.Canceled) {
			h.Gaps = append(h.Gaps, facts.Gap{What: "CAA", Reason: i18n.Tf("the CAA record of %s could not be looked up: %s", at, err)})
		}
	default:
		d.CAAState = facts.Yes
	}
	return d
}

// chain finds out everything about a certificate chain, once per chain: many
// hosts share a certificate.
func (r *run) chain(ctx context.Context, c facts.Chain) rules.Chain {
	sum := sha256.New()
	for _, cert := range c.Certs {
		sum.Write(cert.Raw)
	}
	key := hex.EncodeToString(sum.Sum(nil))
	r.mu.Lock()
	o := r.chains[key]
	if o == nil {
		o = &chainOnce{}
		r.chains[key] = o
	}
	r.mu.Unlock()
	o.once.Do(func() { o.chain = r.examine(ctx, c) })
	out := o.chain
	out.Chain = c
	return out
}

const maxAIA = 1 << 20

func (r *run) examine(ctx context.Context, c facts.Chain) rules.Chain {
	out := rules.Chain{Chain: c}
	leaf := c.Leaf()
	if leaf == nil {
		return out
	}
	others := c.Certs[1:]
	issued := ct.Earliest(leaf)
	out.Sent = r.trust.Evaluate(leaf, others, r.now, issued)
	out.Full = out.Sent
	if missing := r.trust.Missing(leaf, others); missing != nil {
		out.Missing = missing
		out.KnownCA = r.Data.PublicCA(missing)
		if !r.Offline && !out.Sent.Known() && !out.Sent.Private {
			out.Fetched = r.fetchIssuers(ctx, missing, others)
			if len(out.Fetched) > 0 {
				others = append(slices.Clone(others), out.Fetched...)
				out.Full = r.trust.Evaluate(leaf, others, r.now, issued)
			}
		}
	}
	if !out.Full.Known() && !out.Full.Private {
		out.Broken, out.Fault = r.trust.Broken(leaf, others)
	}
	out.CAANames = r.Data.CAAFor(leaf)

	issuer := r.trust.Issuer(leaf, others)
	if best := out.Full.Best(); len(best) > 1 {
		issuer = best[1]
	}
	out.Issuer = issuer
	if out.Full.Known() {
		// Errors in the list show up as missing timestamps.
		out.SCTs, _ = ct.Collect(leaf, issuer, nil, r.Data.Logs)
		out.ChromeCT, out.AppleCT = ct.Check(leaf, out.SCTs, r.today)
	}
	if !r.Offline && !trust.SelfSigned(leaf) && r.today.Before(leaf.NotAfter) {
		if r.selected("trust.revoked") {
			out.Revocation = r.revoke.Check(ctx, leaf, issuer, r.today)
		}
		if out.Full.Known() && (r.selected("renewal.overdue") || r.selected("renewal.ca-asks-replacement")) {
			out.Window = ari.Check(ctx, ari.Getter(r.Get), leaf)
		}
	}
	return out
}

// fetchIssuers completes a chain like browsers do: with the address inside
// the certificate.
func (r *run) fetchIssuers(ctx context.Context, c *x509.Certificate, others []*x509.Certificate) []*x509.Certificate {
	var out []*x509.Certificate
	for range 4 {
		var next *x509.Certificate
		for _, u := range c.IssuingCertificateURL {
			raw, err := r.Get(ctx, u, maxAIA)
			if err != nil {
				continue
			}
			if list, err := certfile.Certificates(raw); err == nil && len(list) > 0 && c.CheckSignatureFrom(list[0]) == nil {
				next = list[0]
				break
			}
		}
		if next == nil {
			break
		}
		out = append(out, next)
		if c = r.trust.Missing(next, append(slices.Clone(others), out...)); c == nil {
			break
		}
	}
	return out
}

// file checks a certificate file.
func (r *run) file(ctx context.Context, f certfile.File) {
	c := facts.Chain{Certs: f.Certs}
	h := &rules.Host{
		Endpoint: &facts.Endpoint{Target: facts.Target{Scheme: "file", Host: f.Path, Origin: facts.Given}, Status: facts.StatusOK, TLS: &facts.TLS{Chains: []facts.Chain{c}}},
		File:     f.Path, KeyMismatch: f.KeyMismatch,
	}
	h.Chains = []rules.Chain{r.chain(ctx, c)}
	r.hosts = append(r.hosts, h)
}

func (r *run) gap(n scanner.NotChecked) {
	r.rep.Coverage.NotChecked = append(r.rep.Coverage.NotChecked, n)
}

func (r *run) notes() {
	add := func(s string) { r.rep.Notes = append(r.rep.Notes, s) }
	if !r.At.IsZero() {
		add(i18n.Tf("Applied for %s, as if nothing was renewed until then.", i18n.Date(r.At)))
	}
	if d := r.rep.Data.AgeDays; d > 70 {
		add(i18n.Tf("The root stores and CT logs are %d days old. Run padlockgo update for current ones.", d))
	}
	if r.Offline {
		add(i18n.T("--offline: revocation, renewal windows, CAA records and missing intermediates were not looked up."))
	}
	if len(r.rep.Coverage.Wildcards) > 0 {
		add(i18n.Tf("Hosts below %s don't appear in the public logs by name. Pass them with --hosts-file.", strings.Join(first(r.rep.Coverage.Wildcards, 3), ", ")))
	}
	most := 0
	for _, h := range r.hosts {
		if h.Target.Scheme == "mysql" && (h.Status == facts.StatusOK || h.Status == facts.StatusNoTLS) {
			most = max(most, h.Connections)
		}
	}
	if most > 0 {
		add(i18n.Tf("MySQL and MariaDB count connections that end without a login; this run added %d. At max_connect_errors (100 by default, so after about %d such runs) the server blocks the address of this machine, for every program on it, until somebody runs FLUSH HOSTS. A login from this address sets the count back to zero.", most, (100+most-1)/most))
	}
	v6, more := 0, 0
	for _, h := range r.hosts {
		for _, a := range h.SkippedAddresses {
			if a.Is6() && !r.Prober.HaveIPv6 {
				v6++
			} else {
				more++
			}
		}
	}
	if v6 > 0 {
		add(i18n.Tf("%d IPv6 address(es) were not checked: this machine has no IPv6 connection.", v6))
	}
	if more > 0 {
		add(i18n.Tf("%d further address(es) were not compared: PadlockGo looks at %d per name.", more, r.Prober.MaxAddrs))
	}
	if len(r.rep.Coverage.Outside) > 0 {
		add(i18n.Tf("Other domains on the same certificates, not checked: %s.", listed(r.rep.Coverage.Outside, 5)))
	}
	if n := len(r.rep.Coverage.Retired); n > 0 {
		add(i18n.Tf("%d name(s) from the logs are no longer in DNS: %s.", n, listed(r.rep.Coverage.Retired, 5)))
	}
}

func first(s []string, n int) []string { return s[:min(n, len(s))] }

func listed(s []string, n int) string {
	if len(s) <= n {
		return strings.Join(s, ", ")
	}
	return strings.Join(s[:n], ", ") + i18n.Tf(" and %d more", len(s)-n)
}

// fmtState is the JSON word for a state.
func fmtState(s facts.State) string {
	if s == facts.NotAsked {
		return facts.Unknown.String()
	}
	return s.String()
}
