// Package facts holds what PadlockGo observed, without any judgement. The
// probe fills it, the rules read it, so every rule can be tested without a
// network and for any date.
package facts

import (
	"crypto/x509"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// State is the answer to a yes/no question about a server. The zero value
// means nobody asked.
type State int

const (
	NotAsked State = iota
	Yes
	No
	// Unknown: it was asked and the answer was ambiguous.
	Unknown
)

func (s State) String() string { return [...]string{"not asked", "yes", "no", "unknown"}[s] }

// Origin says how PadlockGo got to know a host.
type Origin string

const (
	Given     Origin = "given" // named by the user
	FromCT    Origin = "ct"    // found in Certificate Transparency
	FromSAN   Origin = "san"   // named in a certificate that was served
	FromGuess Origin = "www"
)

// Target is a server to check.
type Target struct {
	// Scheme is https, or a protocol that starts in plain text such as smtp
	// (starttls.Ports lists them); "tls" is TLS without HTTP.
	Scheme string
	Host   string // lower case, ASCII (punycode)
	Port   int
	Origin Origin
	// File and Line are where the user wrote it down, if in a file.
	File string
	Line int
}

// URL identifies the target in reports.
func (t Target) URL() string { return t.Scheme + "://" + t.Address() }

// Address is host:port.
func (t Target) Address() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// HTTP reports whether the target is a website.
func (t Target) HTTP() bool { return t.Scheme == "https" }

// Status is how far the check of an endpoint got.
type Status string

const (
	StatusOK          Status = "ok"
	StatusNoDNS       Status = "no-dns"      // the name doesn't resolve
	StatusUnreachable Status = "unreachable" // nothing answers on the port
	StatusNoTLS       Status = "no-tls"      // something answers, but not TLS
	StatusFailed      Status = "failed"      // it could not be found out
)

// Gap is a question that stayed without an answer.
type Gap struct {
	What   string // e.g. "TLS 1.0"
	Reason string
	// Minor: it was left out on purpose and changes no result.
	Minor bool
}

// Endpoint is everything seen at one host and port.
type Endpoint struct {
	Target Target
	Status Status
	// Reason says why Status is not ok.
	Reason string

	Addresses []netip.Addr
	// SkippedAddresses were not tried, e.g. IPv6 on a machine without it.
	SkippedAddresses []netip.Addr
	Servers          []Server
	TLS              *TLS
	Web              *Web
	DNS              *DNS

	Gaps        []Gap
	Connections int
}

// Server is one address of the endpoint.
type Server struct {
	Addr netip.Addr
	// Err is set when no handshake was possible.
	Err string
	// Down: nothing listens there or it never answers.
	Down bool
	// Silent: Down because no answer came in time, not because it was refused.
	Silent bool
	// PlainOnly: it speaks the protocol, but has no STARTTLS.
	PlainOnly bool
	// Away: it speaks the protocol, but not with this address.
	Away  bool
	Chain Chain

	// The rest is only set for the addresses after the one that was examined
	// in full. TLS holds a few answers (Partial), Web the first page.
	TLS  *TLS
	Web  *Web
	Gaps []Gap
}

// TLS is what the server offers.
type TLS struct {
	Versions map[uint16]State
	// Suites the server accepted, per version, in the order it prefers them.
	// For the newest version up to TLS 1.2 the list is complete; for older
	// ones it holds the first pick and the weak suites that are new there.
	Suites map[uint16][]uint16
	Groups []uint16 // TLS 1.3
	// Partial: only a few questions were possible. Suites holds one suite of
	// every weak kind and what a current client gets, Groups only the latter.
	Partial bool
	// Curves12 are the groups seen in TLS 1.2 and older.
	Curves12 []uint16
	// Refused12 are the groups it did not take there when only they were
	// offered.
	Refused12 []uint16
	// OwnOrder says whether the server picks the cipher it likes best (Yes)
	// or the first one on the client's list (No).
	OwnOrder     State
	PostQuantum  State
	Compression  State
	SecureReneg  State
	DHBits       int // the smallest Diffie-Hellman prime seen, 0 if none
	DHPrime      []byte
	ALPN         string
	Negotiated   uint16 // what a current client gets
	NegotiatedCS uint16
	// Chains are the distinct certificate chains the server sent. The first
	// is what a current client gets.
	Chains []Chain
	SCTs   [][]byte // from the TLS extension
	Staple []byte
	// NameWarning: the server said it does not know the name.
	NameWarning bool
	// ClientCertRequired: the server ends the connection without one.
	ClientCertRequired bool
}

// Leaf is the certificate a current client gets, or nil.
func (e *Endpoint) Leaf() *x509.Certificate {
	if e.TLS == nil || len(e.TLS.Chains) == 0 {
		return nil
	}
	return e.TLS.Chains[0].Leaf()
}

// Chain is a list of certificates as a server sent them.
type Chain struct {
	Certs []*x509.Certificate
	// Bad says why a certificate could not be read, if there is one.
	Bad string
}

// Leaf is the server's own certificate.
func (c Chain) Leaf() *x509.Certificate {
	if len(c.Certs) == 0 {
		return nil
	}
	return c.Certs[0]
}

// ParseChain reads the certificates that a server sent.
func ParseChain(ders [][]byte) Chain {
	var c Chain
	for i, der := range ders {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			c.Bad = strings.TrimPrefix(err.Error(), "x509: ")
			if i == 0 {
				return c // without the leaf the rest says nothing
			}
			continue
		}
		c.Certs = append(c.Certs, cert)
	}
	return c
}

// Hop is one step of a redirect chain.
type Hop struct {
	URL      string
	Status   int
	Location string // absolute, empty if there is no redirect
	HSTS     []string
	Err      string
	// NoConn: the connection failed. NotHTTP: something else answered.
	NoConn, NotHTTP bool
	// OldTLS: the server speaks TLS, but a current client can't use it.
	OldTLS bool
}

// Web is what the website does.
type Web struct {
	// Plain starts at http://host/, Secure at https://host/.
	Plain  []Hop
	Secure []Hop
	// PlainState says whether port 80 answers.
	PlainState State
	// Note explains an unknown state.
	Note string
}

// CAA is one CAA record.
type CAA struct {
	Critical bool
	Tag      string
	Value    string
}

// DNS is what the public DNS says.
type DNS struct {
	// CAA is the record set that applies, found at CAADomain.
	CAA       []CAA
	CAADomain string
	CAAState  State
	CAAError  string
	// CNAMEs is the chain of aliases of the host.
	CNAMEs []string
	// DanglingCNAME is the target that doesn't exist.
	DanglingCNAME string
}

// Issued is a certificate that Certificate Transparency knows about.
type Issued struct {
	Names     []string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	SHA256    string // hex, may be empty
	Serial    string // hex, may be empty
}

// Revocation is what the CA's list says about a certificate.
type Revocation struct {
	State  State // Yes means revoked
	When   time.Time
	Reason string
	URL    string
	Note   string // why it is unknown or was not asked
}

// Window is when the CA wants a certificate to be renewed (RFC 9773).
type Window struct {
	Start, End     time.Time
	ExplanationURL string
	State          State
	Note           string
}
