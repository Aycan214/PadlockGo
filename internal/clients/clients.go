// Package clients works out which programs can connect to a server, from what
// the server showed and what the programs are known to offer. It opens no
// connection.
//
// What the programs offer is in clients.json. Every entry names its source:
// the maker's documentation or source code, or a recording of the program's
// first message with test/clients.
package clients

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

// ids is a list of numbers, written "1301 1302" in the file.
type ids []uint16

func (l *ids) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		return err
	}
	for _, f := range strings.Fields(text) {
		n, err := strconv.ParseUint(f, 16, 16)
		if err != nil {
			return err
		}
		*l = append(*l, uint16(n))
	}
	return nil
}

// Client is a program and what it offers. The Maybe lists hold what its
// source leaves open; a result that depends on them is unknown.
type Client struct {
	Name string `json:"name"`
	// Year is when the program came out.
	Year int `json:"year"`
	// Browser: it only opens websites.
	Browser         bool `json:"browser"`
	Versions        ids  `json:"versions"`
	MaybeVersions   ids  `json:"maybe_versions"`
	Suites          ids  `json:"suites"`
	MaybeSuites     ids  `json:"maybe_suites"`
	Groups          ids  `json:"groups"`
	MaybeGroups     ids  `json:"maybe_groups"`
	Signatures      ids  `json:"signatures"` // for TLS 1.3
	MaybeSignatures ids  `json:"maybe_signatures"`
	// DHMin is the shortest Diffie-Hellman key it takes, 0 if that is not
	// known. DHStep: the length must be a multiple of this.
	DHMin  int `json:"dh_min"`
	DHStep int `json:"dh_step"`
	// MessageMax is the longest message it reads, in bytes.
	MessageMax int `json:"message_max"`
	// SignedFrom is the oldest version in which it takes a key exchange that
	// the server signs (ECDHE and DHE).
	SignedFrom ids      `json:"signed_from"`
	Source     []string `json:"source"`
}

//go:embed clients.json
var data []byte

// All are the clients, by maker and age.
var All = func() []Client {
	var out []Client
	if err := json.Unmarshal(data, &out); err != nil {
		panic(err) // a test reads the file
	}
	return out
}()

// Result says whether a client can connect.
type Result struct {
	Name  string
	Year  int
	State facts.State
	// Version is what they agree on, if State is Yes.
	Version uint16
	// Reason says why not, or what is open.
	Reason string
}

// Check goes through the clients. web leaves the browsers in; complete means
// that the lists of the server have no gaps.
func Check(t *facts.TLS, web, complete bool) []Result {
	var out []Result
	for _, c := range All {
		if c.Browser && !web {
			continue
		}
		out = append(out, c.meet(t, complete))
	}
	return out
}

// meet compares one client with the server.
func (c Client) meet(t *facts.TLS, complete bool) Result {
	r := Result{Name: c.Name, Year: c.Year}
	m := match{Client: c, t: t, complete: complete}
	var why string
	if r.Version, why = m.best(); why == "" {
		r.State = facts.Yes
		return r
	}
	m.MaybeVersions, m.MaybeSuites, m.MaybeGroups, m.MaybeSignatures = nil, nil, nil, nil
	m.server = true
	if _, why = m.best(); why == "" {
		r.State, r.Reason = facts.Unknown, i18n.T("not everything is known about the server")
		return r
	}
	m.Client, m.client = c, true
	if _, why = m.best(); why == "" {
		r.State, r.Reason = facts.Unknown, i18n.T("the maker does not document it")
		return r
	}
	r.State, r.Reason = facts.No, why
	return r
}

// match is one client in front of one server. server and client say on which
// side the open questions count as yes.
type match struct {
	Client
	t              *facts.TLS
	complete       bool
	server, client bool
}

func (m match) offered(list, maybe ids) []uint16 {
	if m.client {
		return slices.Concat(list, maybe)
	}
	return list
}

// best tries the newest version both know, as a real handshake does. Only if
// it is open which one that is, any of them will do.
func (m match) best() (version uint16, why string) {
	theirs := m.offered(m.Versions, m.MaybeVersions)
	slices.Sort(theirs)
	slices.Reverse(theirs)
	for _, v := range theirs {
		state := m.t.Versions[v]
		if state != facts.Yes && !(m.server && state != facts.No) {
			continue
		}
		no := m.try(v)
		if no == "" {
			return v, ""
		}
		why = cmp.Or(why, no)
		if state == facts.Yes && slices.Contains(m.Versions, v) {
			break // they settle on this one, whatever comes after it
		}
	}
	if why == "" {
		newest := theirs[0]
		why = i18n.Tf("no TLS version in common: it knows %s at most", tlswire.VersionName(newest))
		for v, state := range m.t.Versions {
			if state == facts.Yes && v < newest {
				why = i18n.Tf("no TLS version in common: it needs %s or newer", tlswire.VersionName(theirs[len(theirs)-1]))
			}
		}
	}
	return 0, why
}

func (m match) try(v uint16) string {
	suites := m.common(v)
	if len(suites) == 0 {
		if m.server && !m.complete {
			return ""
		}
		return i18n.T("no cipher in common")
	}
	if n := m.size(); m.MessageMax > 0 && n > m.MessageMax {
		return i18n.Tf("the certificate chain is too long for it (%d KB)", n/1024)
	}
	if v == tlswire.TLS13 {
		if !m.group(true) {
			return i18n.T("no key exchange group in common")
		}
		return m.signature()
	}
	// Whose order counts can be open, and what the server likes best. That
	// only matters if the outcome is not the same.
	var ends []string
	if m.t.OwnOrder != facts.Yes {
		ends = append(ends, m.first(v, suites))
	}
	if m.t.OwnOrder != facts.No {
		ends = append(ends, m.first(v, m.preferred(v, suites)))
		if len(m.t.Refused12) > 0 {
			// It was never seen choosing between ECDHE and DHE.
			slices.SortStableFunc(suites, func(a, b tlswire.Suite) int { return cmp.Compare(kind(b), kind(a)) })
			ends = append(ends, m.first(v, suites))
		}
	}
	if m.server && slices.Contains(ends, "") {
		return ""
	}
	return cmp.Or(ends...)
}

// kind is 1 for DHE, which some clients take and then stumble over.
func kind(s tlswire.Suite) int {
	if s.Kx == "DHE" {
		return 1
	}
	return 0
}

// first says what comes of the first cipher that the server thinks works for
// both.
func (m match) first(v uint16, suites []tlswire.Suite) (why string) {
	for _, s := range suites {
		no, known := m.exchange(v, s)
		if no == "" || !known {
			return no // this is the one they use, for better or worse
		}
		why = cmp.Or(why, no)
	}
	return why
}

// preferred is the order of a server with its own: the first answer in this
// version is its favorite, after it come the kinds in the usual order.
func (m match) preferred(v uint16, suites []tlswire.Suite) []tlswire.Suite {
	rank := func(s tlswire.Suite) int {
		if len(m.t.Suites[v]) > 0 && s.ID == m.t.Suites[v][0] {
			return -9
		}
		return -slices.Index([]string{"RSA", "DHE", "ECDHE"}, s.Kx)
	}
	suites = slices.Clone(suites)
	slices.SortStableFunc(suites, func(a, b tlswire.Suite) int { return cmp.Compare(rank(a), rank(b)) })
	return suites
}

// size is the length of the certificate message.
func (m match) size() int {
	if len(m.t.Chains) == 0 {
		return 0
	}
	n := 3
	for _, c := range m.t.Chains[0].Certs {
		n += 3 + len(c.Raw)
	}
	return n
}

// common are the ciphers both accept in this version, in the client's order.
func (m match) common(v uint16) []tlswire.Suite {
	server := m.t.Suites[v]
	if v < tlswire.TLS13 {
		// Every cipher was asked about only once. The versions share one
		// list, as far as they can use it; only SSL 3.0, which can't name
		// the site, may show the list of another one.
		server = slices.Clone(server)
		for _, other := range []uint16{tlswire.TLS12, tlswire.TLS11, tlswire.TLS10} {
			server = append(server, m.t.Suites[other]...)
		}
	}
	var out []tlswire.Suite
	for _, id := range m.offered(m.Suites, m.MaybeSuites) {
		if s := tlswire.Lookup(id); slices.Contains(server, id) && s.Since() <= v && (v < tlswire.TLS13) == (s.Kx != "TLS13") {
			out = append(out, s)
		}
	}
	return out
}

// group reports whether both know a curve or group.
func (m match) group(tls13 bool) bool {
	theirs := m.offered(m.Groups, m.MaybeGroups)
	// Servers use one list for all versions.
	server, all := slices.Clone(m.t.Groups), m.complete && len(m.t.Groups) > 0
	if !tls13 {
		server = append(server, m.t.Curves12...)
	}
	return slices.ContainsFunc(theirs, func(id uint16) bool {
		if !tls13 && id >= 0x0100 {
			return false // finite fields and hybrids belong to TLS 1.3
		}
		return slices.Contains(server, id) || m.server && !all && (tls13 || !slices.Contains(m.t.Refused12, id))
	})
}

// exchange checks the key exchange of TLS 1.2 and older: "" if it works.
// known says that the server can tell from the client's first message, and
// goes for another cipher then.
func (m match) exchange(v uint16, s tlswire.Suite) (why string, known bool) {
	signed := s.Kx == "ECDHE" || s.Kx == "DHE"
	switch bits := m.t.DHBits; {
	case s.Kx == "ECDHE" && !m.group(false):
		return i18n.T("no key exchange group in common"), true
	case signed && len(m.SignedFrom) > 0 && v < m.SignedFrom[0]:
		return i18n.Tf("it takes no signature with SHA-1, which %s needs", tlswire.VersionName(v)), false
	case s.Kx == "DHE" && bits > 0 && (bits < m.DHMin || m.DHMin == 0 && bits < 1024 && !m.client):
		return i18n.Tf("the Diffie-Hellman key is too short for it (%d bits)", bits), false
	case s.Kx == "DHE" && m.DHStep > 0 && bits%m.DHStep != 0:
		return i18n.Tf("it takes no Diffie-Hellman key of this size (%d bits)", bits), false
	}
	leaves := m.leaves()
	if len(leaves) == 0 && !m.server && s.Auth == "ECDSA" {
		return i18n.T("the certificate could not be read"), true
	}
	for _, leaf := range leaves {
		no := ""
		switch key := leaf.PublicKey.(type) {
		case *rsa.PublicKey:
			if s.Auth != "RSA" {
				continue
			}
			no = m.tiny(key)
		case *ecdsa.PublicKey:
			if s.Auth != "ECDSA" {
				continue
			}
			id := curve(key.Curve)
			if id == 0 || slices.Contains(m.offered(m.Groups, m.MaybeGroups), id) {
				break
			}
			// Not every server minds that the client left this curve out, and
			// one that can verify the key takes it then.
			if !m.server || !slices.ContainsFunc(signatures[id], func(id uint16) bool { return slices.Contains(m.Signatures, id) }) {
				no = strange(leaf)
			}
		case ed25519.PublicKey:
			if s.Auth != "ECDSA" {
				continue
			}
			if !slices.Contains(m.offered(m.Signatures, m.MaybeSignatures), 0x0807) {
				no = strange(leaf)
			}
		default:
			if !m.server {
				no = strange(leaf)
			}
		}
		if no == "" {
			return "", true
		}
		why = no
	}
	return why, true
}

// tiny is about RSA keys so short that nobody promises anything. Whether a
// client trusts a weak key is another question.
func (m match) tiny(key *rsa.PublicKey) string {
	if bits := key.N.BitLen(); bits < 1024 && !m.client {
		return i18n.Tf("the RSA key is too short for it (%d bits)", bits)
	}
	return ""
}

// signatures are the ones that belong to a key on this curve.
var signatures = map[uint16][]uint16{0x0017: {0x0403}, 0x0018: {0x0503}, 0x0019: {0x0603}}

// signature checks whether the client can verify one of the server's keys in
// TLS 1.3.
func (m match) signature() string {
	theirs := m.offered(m.Signatures, m.MaybeSignatures)
	why := ""
	leaves := m.leaves()
	if len(leaves) == 0 && !m.server {
		return i18n.T("the certificate could not be read")
	}
	for _, leaf := range leaves {
		var usable []uint16
		no := strange(leaf)
		switch key := leaf.PublicKey.(type) {
		case *rsa.PublicKey:
			usable = []uint16{0x0804, 0x0805, 0x0806}
			if tiny := m.tiny(key); tiny != "" {
				usable, no = nil, tiny
			}
		case *ecdsa.PublicKey:
			usable = signatures[curve(key.Curve)]
		case ed25519.PublicKey:
			usable = []uint16{0x0807}
		default:
			if m.server {
				return "" // crypto/x509 can't read this key
			}
		}
		if slices.ContainsFunc(usable, func(id uint16) bool { return slices.Contains(theirs, id) }) {
			return ""
		}
		why = no
	}
	return why
}

// leaves are the certificates the server has.
func (m match) leaves() []*x509.Certificate {
	var out []*x509.Certificate
	for _, c := range m.t.Chains {
		if leaf := c.Leaf(); leaf != nil {
			out = append(out, leaf)
		}
	}
	return out
}

func strange(leaf *x509.Certificate) string {
	return i18n.Tf("it does not know keys of the type %s", keyName(leaf))
}

func keyName(leaf *x509.Certificate) string {
	switch key := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + key.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return leaf.PublicKeyAlgorithm.String()
}

func curve(c elliptic.Curve) uint16 {
	switch c {
	case elliptic.P256():
		return 0x0017
	case elliptic.P384():
		return 0x0018
	case elliptic.P521():
		return 0x0019
	}
	return 0
}
