package probe

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/testpki"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

const greeting = "\x33\x00\x00\x00\x0a8.4.0\x00\x07\x00\x00\x00abcdefgh\x00\xff\xff\x2d\x02\x00\xff\xdf\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00abcdefghijkl\x00"

// database is a MySQL server up to the end of the TLS handshake.
func database(t *testing.T, cfg *tls.Config, first string, do func(int, net.Conn) bool) (*gate, int) {
	g, port := listen(t, do)
	go func() {
		for {
			c, err := g.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				io.WriteString(c, first)
				if _, err := io.ReadFull(c, make([]byte, 36)); err != nil {
					return
				}
				tls.Server(c, cfg).Handshake()
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return g, port
}

func mysql(port int) facts.Target {
	return facts.Target{Scheme: "mysql", Host: host, Port: port, Origin: facts.Given}
}

func serious(e *facts.Endpoint) (out []facts.Gap) {
	for _, g := range e.Gaps {
		if !g.Minor {
			out = append(out, g)
		}
	}
	return out
}

// MySQL counts every connection without a login and shuts the address out
// after some, so the answers have to come from a handful.
func TestDatabaseWithFewConnections(t *testing.T) {
	g, port := database(t, config(host), greeting, nil)
	e := prober().Endpoint(context.Background(), mysql(port))
	if e.Status != facts.StatusOK || len(serious(e)) > 0 || len(e.Gaps) == 0 {
		t.Fatalf("%s %q %+v", e.Status, e.Reason, e.Gaps)
	}
	if n := int(g.n.Load()); n > 5 || n != e.Connections {
		t.Errorf("%d connections, reported %d", n, e.Connections)
	}
	e.TLS.Versions[tlswire.SSL20] = facts.No // not asked: no build has it
	versions(t, e, tlswire.TLS12, tlswire.TLS13)
	if e.Leaf() == nil || e.TLS.PostQuantum != facts.Yes || !e.TLS.Partial || len(e.TLS.Suites[tlswire.TLS12]) == 0 {
		t.Errorf("%+v", e.TLS)
	}
}

// An old server needs more questions; every kind of weak cipher shows.
func TestOldDatabase(t *testing.T) {
	cfg := config(host)
	leaf := ca.LeafKey(testpki.RSA2048, []string{host})
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{leaf.Cert.Raw}, PrivateKey: leaf.Key}}
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS10, tls.VersionTLS12
	cfg.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_RSA_WITH_RC4_128_SHA}
	g, port := database(t, cfg, greeting, nil)
	e := prober().Endpoint(context.Background(), mysql(port))
	if e.Status != facts.StatusOK || len(serious(e)) > 0 {
		t.Fatalf("%s %q %+v", e.Status, e.Reason, e.Gaps)
	}
	e.TLS.Versions[tlswire.SSL20] = facts.No // not asked: no build has it
	versions(t, e, tlswire.TLS10, tlswire.TLS11, tlswire.TLS12)
	var got []uint16
	for _, l := range e.TLS.Suites {
		got = append(got, l...)
	}
	for _, id := range cfg.CipherSuites {
		if !slices.Contains(got, id) {
			t.Errorf("%s is missing", tlswire.Lookup(id).Name)
		}
	}
	if n := g.n.Load(); n > 10 {
		t.Errorf("%d connections", n)
	}
	t.Logf("%d connections", g.n.Load())
}

// Whatever happens, ten connections to one address are the end, also when two
// names lead there.
func TestDatabaseLimitIsFixed(t *testing.T) {
	hold := hang(t)
	for name, do := range map[string]func(int, net.Conn) bool{
		"hangs up after three": func(n int, c net.Conn) bool {
			if n > 3 {
				c.Close()
			}
			return n > 3
		},
		"silent after two": func(n int, c net.Conn) bool {
			if n > 2 {
				hold(c)
			}
			return n > 2
		},
		"every second one lost": func(n int, c net.Conn) bool {
			if n%2 == 0 {
				hold(c)
			}
			return n%2 == 0
		},
	} {
		g, port := database(t, config(host), greeting, do)
		p := prober()
		p.Timeout, p.Budget, p.patience = 200*time.Millisecond, 20*time.Second, 100*time.Millisecond
		for range 2 {
			if e := p.Endpoint(context.Background(), mysql(port)); e.Status == facts.StatusOK && len(serious(e)) == 0 && name != "every second one lost" {
				t.Errorf("%s: nothing is missing, %v", name, e.TLS.Versions)
			}
		}
		if n := g.n.Load(); n > 10 {
			t.Errorf("%s: %d connections", name, n)
		}
	}
}

// A server that already shut us out, or knows no account for this address,
// says so before anything else. That is no judgement about its TLS.
func TestDatabaseTurnsUsAway(t *testing.T) {
	no := "\x45\x00\x00\x00\xff\x69\x04Host '192.0.2.7' is blocked because of many connection errors....."
	g, port := database(t, config(host), no, nil)
	e := prober().Endpoint(context.Background(), mysql(port))
	if e.Status != facts.StatusFailed || !strings.Contains(e.Reason, "blocked because of many connection errors") || e.Servers[0].PlainOnly {
		t.Errorf("%s %q", e.Status, e.Reason)
	}
	if n := g.n.Load(); n > 1 {
		t.Errorf("%d connections", n)
	}
	g, port = database(t, config(host), strings.Replace(greeting, "\xff\xff\x2d", "\xff\xf7\x2d", 1), nil)
	if e = prober().Endpoint(context.Background(), mysql(port)); !e.Servers[0].PlainOnly || g.n.Load() > 1 {
		t.Errorf("without TLS: %s %q", e.Status, e.Reason)
	}
}
