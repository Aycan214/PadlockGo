package dnsq

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Aycan214/padlockgo/internal/facts"
)

func caaData(flags byte, tag, value string) []byte {
	return append(append([]byte{flags, byte(len(tag))}, tag...), value...)
}

// zone answers like a small resolver.
func zone(q []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil {
		return nil
	}
	name, typ := strings.TrimSuffix(m.Questions[0].Name.String(), "."), m.Questions[0].Type
	m.Response = true
	add := func(owner string, b dnsmessage.ResourceBody, t dnsmessage.Type) {
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner + "."), Type: t, Class: dnsmessage.ClassINET}, Body: b})
	}
	caa := func(owner string, data []byte) {
		add(owner, &dnsmessage.UnknownResource{Type: typeCAA, Data: data}, typeCAA)
	}
	switch {
	case name == "broken.example":
		m.RCode = dnsmessage.RCodeServerFailure
	case typ == typeCAA && name == "example.com":
		caa(name, caaData(0, "issue", "ca.example"))
		caa(name, caaData(128, "IssueWild", ";"))
	case typ == typeCAA && name == "alias.example.com": // records behind an alias count
		add(name, &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("cdn.example.")}, dnsmessage.TypeCNAME)
		caa("cdn.example", caaData(0, "issue", "cdn-ca.example"))
	case typ == typeCAA && name == "bad.example":
		caa(name, []byte{0, 9, 'x'})
	case typ == dnsmessage.TypeA && name == "www.example.com":
		add(name, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}, dnsmessage.TypeA)
	case typ == dnsmessage.TypeA && name == "shop.example.com":
		m.RCode = dnsmessage.RCodeNameError
		add(name, &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("Old.Shop.example.")}, dnsmessage.TypeCNAME)
	case typ == dnsmessage.TypeA:
		m.RCode = dnsmessage.RCodeNameError
	}
	out, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return out
}

func server(t *testing.T, asked *atomic.Int32) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(zone(b))
	}))
	t.Cleanup(s.Close)
	return s
}

func check(t *testing.T, c *Client) {
	t.Helper()
	ctx := context.Background()
	want := []facts.CAA{{Tag: "issue", Value: "ca.example"}, {Critical: true, Tag: "issuewild", Value: ";"}}
	for _, host := range []string{"example.com", "a.b.example.com", "*.example.com"} {
		if recs, at, err := c.CAA(ctx, host); err != nil || at != "example.com" || !reflect.DeepEqual(recs, want) {
			t.Errorf("%s: %v at %q, %v", host, recs, at, err)
		}
	}
	if recs, at, err := c.CAA(ctx, "alias.example.com"); err != nil || at != "alias.example.com" || len(recs) != 1 || recs[0].Value != "cdn-ca.example" {
		t.Errorf("behind an alias: %v at %q, %v", recs, at, err)
	}
	if recs, _, err := c.CAA(ctx, "www.none.example"); err != nil || len(recs) != 0 {
		t.Errorf("no record: %v, %v", recs, err)
	}
	if _, at, err := c.CAA(ctx, "www.bad.example"); !errors.Is(err, ErrBadCAA) || at != "bad.example" {
		t.Errorf("malformed: %q, %v", at, err)
	}
	if _, _, err := c.CAA(ctx, "broken.example"); err == nil {
		t.Error("a failed lookup looks like no record")
	}
	if chain, missing, err := c.CNAME(ctx, "shop.example.com"); err != nil || !missing || len(chain) != 1 || chain[0] != "old.shop.example" {
		t.Errorf("dangling: %v %v %v", chain, missing, err)
	}
	if ok, err := c.Exists(ctx, "www.example.com"); !ok || err != nil {
		t.Errorf("%v %v", ok, err)
	}
	if ok, err := c.Exists(ctx, "nothing.example.com"); ok || err != nil {
		t.Errorf("%v %v", ok, err)
	}
}

func TestHTTPS(t *testing.T) {
	var asked atomic.Int32
	c := New("", 5*time.Second, "test")
	c.Servers = []string{server(t, &asked).URL}
	check(t, c)
	before := asked.Load()
	c.CAA(context.Background(), "x.example.com")
	c.CAA(context.Background(), "x.example.com")
	if n := asked.Load() - before; n != 1 {
		t.Errorf("%d questions for an answer that is known", n)
	}
}

func TestSecondService(t *testing.T) {
	var asked atomic.Int32
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer down.Close()
	c := New("", 5*time.Second, "test")
	c.Servers = []string{down.URL, server(t, &asked).URL}
	check(t, c)
}

// A company resolver: UDP, and TCP when the answer is cut off.
func TestPlain(t *testing.T) {
	for _, truncate := range []bool{false, true} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		u, err := net.ListenPacket("udp", l.Addr().String())
		if err != nil {
			t.Skip(err)
		}
		defer u.Close()
		go func() {
			b := make([]byte, 4096)
			for {
				n, from, err := u.ReadFrom(b)
				if err != nil {
					return
				}
				a := zone(b[:n])
				if truncate {
					a = append([]byte{}, a[:12]...)
					a[2] |= 2
				}
				u.WriteTo(append([]byte{a[0] ^ 1}, a[1:]...), from) // a forged answer first
				u.WriteTo(a, from)
			}
		}()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				var size [2]byte
				io.ReadFull(c, size[:])
				q := make([]byte, binary.BigEndian.Uint16(size[:]))
				io.ReadFull(c, q)
				a := zone(q)
				c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
				c.Close()
			}
		}()
		check(t, New(l.Addr().String(), 5*time.Second, "test"))
	}
}

// A firewall that lets neither DNS over HTTPS service through.
func TestMachineResolverIsLast(t *testing.T) {
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer u.Close()
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			u.WriteTo(zone(b[:n]), from)
		}
	}()
	var tried atomic.Int32
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closed.Close()
	go func() {
		for {
			c, err := closed.Accept()
			if err != nil {
				return
			}
			tried.Add(1)
			c.Close()
		}
	}()
	c := New("", 5*time.Second, "test")
	c.Servers = []string{"https://" + closed.Addr().String(), u.LocalAddr().String()}
	check(t, c)
	if n := tried.Load(); n > 8 { // broken.example goes round all servers
		t.Errorf("the blocked service was tried %d times; the one that works should come first", n)
	}
	c = New("", 5*time.Second, "test")
	c.Servers = []string{"https://" + closed.Addr().String() + "/dns-query"}
	if _, _, err := c.CAA(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "no DNS server answered (asked: 127.0.0.1:") || strings.Contains(err.Error(), "EOF") {
		t.Errorf("%v", err)
	}
}

func TestNameservers(t *testing.T) {
	got := nameservers("# made by hand\nsearch corp.example\nnameserver 10.0.0.53\nnameserver\nnameserver fd00::1\nnameserver not-an-address\noptions edns0\n")
	if want := []string{"10.0.0.53:53", "[fd00::1]:53"}; !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	for _, s := range system() {
		if _, _, err := net.SplitHostPort(s); err != nil {
			t.Error(err)
		}
	}
	t.Log("this machine:", len(system()))
}

func TestResolverAddress(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.53": "10.0.0.53:53", "10.0.0.53:5353": "10.0.0.53:5353", "fd00::1": "[fd00::1]:53", "[fd00::1]:54": "[fd00::1]:54"} {
		if got := New(in, 0, "").Servers; len(got) != 1 || got[0] != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func FuzzParse(f *testing.F) {
	m := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: typeCAA, Class: dnsmessage.ClassINET}}}
	q, _ := m.Pack()
	f.Add(zone(q))
	f.Fuzz(func(_ *testing.T, b []byte) { parse(b) })
}
