// Package dnsq asks for the DNS records that the operating system can't look
// up: CAA and the CNAME chain. It uses DNS over HTTPS by default, because
// company networks block port 53 and Windows has no CAA lookup at all.
package dnsq

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Aycan214/certgate/internal/facts"
	"github.com/Aycan214/certgate/internal/i18n"
)

const typeCAA dnsmessage.Type = 257

// Client asks a resolver. Answers are kept for the run.
type Client struct {
	// Servers are DNS over HTTPS addresses, tried in order.
	Servers []string
	// Plain is a resolver as host:port, used instead of Servers when set.
	Plain     string
	HTTP      *http.Client
	Timeout   time.Duration
	UserAgent string

	mu    sync.Mutex
	cache map[string]*entry
}

type entry struct {
	once sync.Once
	ans  Answer
	err  error
}

// New returns a client for the public resolvers of Cloudflare and Google, or
// for resolver if that is not empty.
func New(resolver string, timeout time.Duration, userAgent string) *Client {
	c := &Client{
		Servers: []string{"https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"},
		HTTP:    &http.Client{Timeout: timeout}, Timeout: timeout, UserAgent: userAgent, cache: map[string]*entry{},
	}
	if resolver != "" {
		if _, _, err := net.SplitHostPort(resolver); err != nil {
			resolver = net.JoinHostPort(strings.Trim(resolver, "[]"), "53")
		}
		c.Plain = resolver
	}
	return c
}

// Answer is a DNS answer.
type Answer struct {
	// Missing: the name does not exist (NXDOMAIN).
	Missing bool
	CNAMEs  []string // in the order of the chain
	CAA     []facts.CAA
	Addrs   int
}

// ask returns the answer for name and type, from memory if it can.
func (c *Client) ask(ctx context.Context, name string, typ dnsmessage.Type) (Answer, error) {
	key := fmt.Sprint(typ, " ", strings.ToLower(name))
	c.mu.Lock()
	e := c.cache[key]
	if e == nil {
		e = &entry{}
		c.cache[key] = e
	}
	c.mu.Unlock()
	e.once.Do(func() { e.ans, e.err = c.query(ctx, name, typ) })
	return e.ans, e.err
}

func (c *Client) query(ctx context.Context, name string, typ dnsmessage.Type) (Answer, error) {
	q, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return Answer{}, err
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: q, Type: typ, Class: dnsmessage.ClassINET}},
	}
	if c.Plain != "" {
		msg.ID = uint16(rand.Uint32())
	}
	raw, err := msg.Pack()
	if err != nil {
		return Answer{}, err
	}
	if c.Plain != "" {
		b, err := c.plain(ctx, raw)
		if err != nil {
			return Answer{}, err
		}
		return parse(b)
	}
	var last error
	for _, server := range c.Servers {
		for range 2 {
			b, err := c.https(ctx, server, raw)
			if err == nil {
				var a Answer
				if a, err = parse(b); err == nil {
					return a, nil
				}
			}
			last = err
			if ctx.Err() != nil {
				return Answer{}, last
			}
		}
	}
	return Answer{}, last
}

func (c *Client) https(ctx context.Context, server string, raw []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf(i18n.T("the DNS service answered HTTP %d"), resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<16))
}

// plain asks over UDP and repeats over TCP if the answer was cut off.
func (c *Client) plain(ctx context.Context, raw []byte) ([]byte, error) {
	d := net.Dialer{Timeout: c.Timeout}
	var last error
	for range 2 {
		conn, err := d.DialContext(ctx, "udp", c.Plain)
		if err != nil {
			return nil, err
		}
		conn.SetDeadline(time.Now().Add(c.Timeout / 2))
		buf := make([]byte, 4096)
		if _, err = conn.Write(raw); err == nil {
			var n int
			for {
				if n, err = conn.Read(buf); err != nil {
					break
				}
				if n < 12 || !bytes.Equal(buf[:2], raw[:2]) {
					continue // not the answer to this question
				}
				conn.Close()
				if buf[2]&2 != 0 { // truncated
					return c.tcp(ctx, raw)
				}
				return buf[:n], nil
			}
		}
		last = err
		conn.Close()
	}
	return nil, last
}

func (c *Client) tcp(ctx context.Context, raw []byte) ([]byte, error) {
	d := net.Dialer{Timeout: c.Timeout}
	conn, err := d.DialContext(ctx, "tcp", c.Plain)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(c.Timeout))
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err = io.ReadFull(conn, b)
	return b, err
}

func parse(b []byte) (Answer, error) {
	var a Answer
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return a, err
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		a.Missing = true
	default:
		return a, fmt.Errorf(i18n.T("the resolver answered %s"), strings.TrimPrefix(h.RCode.String(), "RCode"))
	}
	if err := p.SkipAllQuestions(); err != nil {
		return a, err
	}
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return a, nil
		}
		if err != nil {
			return a, err
		}
		switch rh.Type {
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return a, err
			}
			a.CNAMEs = append(a.CNAMEs, strings.ToLower(strings.TrimSuffix(r.CNAME.String(), ".")))
		case typeCAA:
			r, err := p.UnknownResource()
			if err != nil {
				return a, err
			}
			rec, err := caa(r.Data)
			if err != nil {
				return a, err
			}
			a.CAA = append(a.CAA, rec)
		default:
			if rh.Type == dnsmessage.TypeA || rh.Type == dnsmessage.TypeAAAA {
				a.Addrs++
			}
			if err := p.SkipAnswer(); err != nil {
				return a, err
			}
		}
	}
}

// ErrBadCAA is returned for a CAA record that can't be read. A CA must not
// issue then, so it is worth reporting.
var ErrBadCAA = errors.New(i18n.N("a CAA record is malformed"))

func caa(b []byte) (facts.CAA, error) {
	if len(b) < 2 || int(b[1]) == 0 || len(b) < 2+int(b[1]) {
		return facts.CAA{}, ErrBadCAA
	}
	n := int(b[1])
	return facts.CAA{Critical: b[0]&0x80 != 0, Tag: strings.ToLower(string(b[2 : 2+n])), Value: string(b[2+n:])}, nil
}

// CAA finds the record set that applies to host: its own, or that of the
// closest parent (RFC 8659, section 3).
func (c *Client) CAA(ctx context.Context, host string) (records []facts.CAA, at string, err error) {
	name := strings.TrimSuffix(strings.TrimPrefix(host, "*."), ".")
	for name != "" {
		a, err := c.ask(ctx, name, typeCAA)
		if err != nil {
			return nil, name, err
		}
		if len(a.CAA) > 0 {
			return a.CAA, name, nil
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return nil, "", nil
}

// CNAME returns the aliases of host and whether the end of the chain exists.
func (c *Client) CNAME(ctx context.Context, host string) (chain []string, missing bool, err error) {
	a, err := c.ask(ctx, host, dnsmessage.TypeA)
	return a.CNAMEs, a.Missing, err
}

// Exists reports whether the name has any address, used to find wildcards.
func (c *Client) Exists(ctx context.Context, host string) (bool, error) {
	a, err := c.ask(ctx, host, dnsmessage.TypeA)
	return a.Addrs > 0, err
}
