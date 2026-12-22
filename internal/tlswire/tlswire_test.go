package tlswire

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSuiteTable(t *testing.T) {
	for id, want := range map[uint16]Suite{
		0x0005: {Kx: "RSA", Auth: "RSA", Enc: "RC4"},
		0x0003: {Kx: "RSA", Auth: "RSA", Enc: "RC4", Export: true},
		0x000a: {Kx: "RSA", Auth: "RSA", Enc: "3DES"},
		0x0014: {Kx: "DHE", Auth: "RSA", Enc: "DES", Export: true},
		0x0018: {Kx: "DH_anon", Auth: "anon", Enc: "RC4"},
		0x003b: {Kx: "RSA", Auth: "RSA", Enc: "NULL"},
		0x009e: {Kx: "DHE", Auth: "RSA", Enc: "AES", AEAD: true},
		0xc02b: {Kx: "ECDHE", Auth: "ECDSA", Enc: "AES", AEAD: true},
		0xcca8: {Kx: "ECDHE", Auth: "RSA", Enc: "CHACHA20", AEAD: true},
		0x1301: {Kx: "TLS13", Auth: "any", Enc: "AES", AEAD: true},
		0xc0b4: {Kx: "TLS13", Auth: "any", Enc: "NULL"}, // integrity only
		0xc025: {Kx: "ECDH", Auth: "ECDSA", Enc: "AES"},
		0x008c: {Kx: "PSK", Auth: "any", Enc: "AES"},
	} {
		got := Lookup(id)
		want.ID, want.Name = id, got.Name
		if got != want {
			t.Errorf("0x%04x %s: got %+v", id, got.Name, got)
		}
	}
	weak, other := WeakSuites(), OtherSuites()
	t.Logf("%d weak and %d other suites", len(weak), len(other))
	for _, id := range weak {
		if s := Lookup(id); !s.Broken() && s.Enc != "3DES" {
			t.Errorf("%s is in the weak list", s.Name)
		}
	}
	for _, id := range other {
		if s := Lookup(id); s.Broken() || s.Enc == "3DES" || s.Kx == "TLS13" || s.Kx == "PSK" {
			t.Errorf("%s is in the other list", s.Name)
		}
	}
	// Everything a real server could pick must be in one of the two lists.
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		in := false
		for _, id := range append(append(weak, other...), Suites13...) {
			in = in || id == s.ID
		}
		if !in {
			t.Errorf("crypto/tls knows %s, the prober never asks for it", s.Name)
		}
	}
}

func testCert(t testing.TB) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func serve(t testing.TB, cfg *tls.Config) string {
	cfg.Certificates = []tls.Certificate{testCert(t)}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tls.Server(c, cfg).Handshake()
			}()
		}
	}()
	return l.Addr().String()
}

func ask(t testing.TB, addr string, h Hello) Reply {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r, err := Ask(c, h, time.Now().Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAgainstGoServer(t *testing.T) {
	addr := serve(t, &tls.Config{MinVersion: tls.VersionTLS12})
	all12 := Hello{Version: TLS12, Suites: OtherSuites(), Groups: Groups12(), ServerName: "localhost", Compression: true}

	r := ask(t, addr, all12)
	if r.Outcome != Accepted || r.Version != TLS12 || Lookup(r.Suite).Kx != "ECDHE" || r.Group != 0x001d {
		t.Errorf("TLS 1.2: %+v", r)
	}
	if len(r.Certificates) != 1 || !r.SecureRenegotiation || !r.ExtendedMasterSecret || r.Compression != 0 {
		t.Errorf("TLS 1.2 details: %d certificates, %+v", len(r.Certificates), r)
	}

	r = ask(t, addr, Hello{Version: TLS13, Suites: Suites13, Groups: Groups13(), ServerName: "localhost"})
	if r.Outcome != Accepted || r.Version != TLS13 || !r.Retry || !LookupGroup(r.Group).PostQuantum {
		t.Errorf("TLS 1.3 with an empty key_share: %+v", r)
	}
	r = ask(t, addr, Hello{Version: TLS13, Suites: Suites13, Groups: []uint16{0x0018}, ServerName: "localhost"})
	if r.Outcome != Accepted || r.Group != 0x0018 {
		t.Errorf("TLS 1.3 with secp384r1 only: %+v", r)
	}

	for name, h := range map[string]Hello{
		"TLS 1.1":            {Version: TLS11, Suites: OtherSuites(), Groups: Groups12(), ServerName: "localhost"},
		"SSL 3.0":            {Version: SSL30, Suites: OtherSuites()},
		"weak suites":        {Version: TLS12, Suites: WeakSuites(), Groups: Groups12(), ServerName: "localhost"},
		"group it can't use": {Version: TLS13, Suites: Suites13, Groups: []uint16{0x0100}, ServerName: "localhost"},
	} {
		if r := ask(t, addr, h); r.Outcome != Refused || r.Alert == 0 {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestPaddingAvoidsTheBadRange(t *testing.T) {
	for n := range 200 {
		h := Hello{Version: TLS12, Suites: make([]uint16, n), Groups: Groups12(), ServerName: strings.Repeat("a", 10)}
		b := h.Marshal()
		size := len(b) - 5
		if size > 0xff && size < 0x200 {
			t.Fatalf("%d suites give a ClientHello of %d bytes", n, size)
		}
		if int(b[3])<<8|int(b[4]) != size || int(b[6])<<16|int(b[7])<<8|int(b[8]) != size-4 {
			t.Fatalf("%d suites: wrong length fields", n)
		}
	}
}

// answer plays a server that sends data and closes.
func answer(t *testing.T, data []byte, wait time.Duration) Reply {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 4096)
		c.Read(buf)
		c.Write(data)
		time.Sleep(wait)
		c.Close()
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r, err := Ask(c, Hello{Version: TLS12, Suites: OtherSuites()}, time.Now().Add(300*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOutcomes(t *testing.T) {
	if r := answer(t, []byte("HTTP/1.1 400 Bad Request\r\nServer: x\r\n\r\n"), 0); r.Outcome != NotTLS || r.Plain != "HTTP/1.1 400 Bad Request" {
		t.Errorf("plain HTTP: %+v", r)
	}
	if r := answer(t, nil, 0); r.Outcome != Dropped {
		t.Errorf("closed connection: %+v", r)
	}
	if r := answer(t, nil, time.Second); r.Outcome != Silent {
		t.Errorf("no answer: %+v", r)
	}
	if r := answer(t, []byte{21, 3, 1, 0, 2, 2, 40}, 0); r.Outcome != Refused || r.Alert != 40 {
		t.Errorf("alert: %+v", r)
	}
	// A warning about the name is not a refusal.
	if r := answer(t, []byte{21, 3, 1, 0, 2, 1, 112, 21, 3, 1, 0, 2, 2, 70}, 0); r.Outcome != Refused || r.Alert != 70 || !r.NameWarning {
		t.Errorf("name warning: %+v", r)
	}
}

func TestSSL2Answers(t *testing.T) {
	hello := func(version, ciphers byte) []byte {
		msg := []byte{4, 0, 1, 0, version, 0, 4, 0, ciphers, 0, 2, 'c', 'e', 'r', 't'}
		msg = append(msg, make([]byte, int(ciphers)+2)...)
		return append([]byte{0x80, byte(len(msg))}, msg...)
	}
	for _, x := range []struct {
		name string
		b    []byte
		want Outcome
	}{
		{"accepted", hello(2, 6), Accepted},
		{"no ciphers", hello(2, 0), Refused},
		{"another version", hello(3, 6), Refused},
		{"cut off", hello(2, 6)[:12], Refused},
		{"TLS alert", []byte{21, 3, 1, 0, 2, 2, 70}, Refused},
		{"plain HTTP", []byte("HTTP/1.1 400 Bad Request\r\n\r\n"), Refused},
		{"closed", nil, Dropped},
	} {
		r, err := readSSL2(bytes.NewReader(x.b))
		if err != nil || r.Outcome != x.want {
			t.Errorf("%s: %+v %v", x.name, r, err)
		}
		if x.want == Accepted && (r.Version != SSL20 || len(r.Certificates) != 1 || string(r.Certificates[0]) != "cert") {
			t.Errorf("%s: %+v", x.name, r)
		}
	}
}

func FuzzReadSSL2(f *testing.F) {
	f.Add([]byte{0x80, 19, 4, 0, 1, 0, 2, 0, 0, 0, 6, 0, 2, 1, 2, 3, 4, 5, 6, 7, 8})
	f.Add([]byte{0, 3, 1, 4, 0, 1, 0, 2})
	f.Fuzz(func(_ *testing.T, b []byte) { readSSL2(bytes.NewReader(b)) })
}

func FuzzRead(f *testing.F) {
	f.Add([]byte{22, 3, 3, 0, 4, 2, 0, 0, 0})
	f.Add([]byte{21, 3, 1, 0, 2, 2, 40})
	hello := append([]byte{3, 3}, make([]byte, 32)...)
	hello = append(hello, 0, 0xc0, 0x2f, 0, 0, 5, 0xff, 1, 0, 1, 0)
	msg := append([]byte{2, 0, 0, byte(len(hello))}, hello...)
	msg = append(msg, 12, 0, 0, 4, 3, 0, 23, 0, 14, 0, 0, 0)
	f.Add(append([]byte{22, 3, 3, 0, byte(len(msg))}, msg...))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, _ := read(strings.NewReader(string(b)), TLS12)
		if r.Outcome < Accepted || r.Outcome > NotTLS {
			t.Fatal(r.Outcome)
		}
	})
}
