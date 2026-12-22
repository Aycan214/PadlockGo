package starttls

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// dialogue plays a server: every step is what it waits for and what it sends.
func dialogue(t *testing.T, steps [][2]string) net.Conn {
	client, server := net.Pipe()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	server.SetDeadline(time.Now().Add(3 * time.Second))
	t.Cleanup(func() { client.Close() })
	go func() {
		defer server.Close()
		r := bufio.NewReader(server)
		for _, s := range steps {
			if s[0] != "" {
				b := make([]byte, len(s[0]))
				if _, err := io.ReadFull(r, b); err != nil || string(b) != s[0] {
					t.Errorf("client sent %q, want %q (%v)", b, s[0], err)
					return
				}
			}
			if _, err := io.WriteString(server, s[1]); err != nil {
				return
			}
		}
		io.Copy(io.Discard, r)
	}()
	return client
}

func TestStart(t *testing.T) {
	const ehlo = "EHLO padlockgo.invalid\r\n"
	const (
		features = "<?xml version='1.0'?><stream:stream id='1'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>"
		starttls = "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"
		ldap     = "\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037"
		// what MySQL 8.4 sends, shortened
		hello      = "\x15\x00\x00\x00\x0a8.4\x00\x07\x00\x00\x00abcdefgh\x00\xff\xff\x2d"
		sslRequest = "\x20\x00\x00\x01\x00\x8a\x08\x00\x00\x00\x00\x01\x21\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
		rdp        = "\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00"
	)
	stream := func(kind string) string {
		return "<?xml version='1.0'?><stream:stream to='example.com' xmlns='jabber:" + kind + "' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
	}
	long := strings.Repeat("x", 5000) + "\r\n"
	for name, tc := range map[string]struct {
		scheme string
		steps  [][2]string
		want   string // "" is success
	}{
		"smtp":                   {"smtp", [][2]string{{"", "220-hello\r\n220 ready\r\n"}, {ehlo, "250-mx\r\n250-SIZE 1\r\n250 STARTTLS\r\n"}, {"STARTTLS\r\n", "220 go\r\n"}}, ""},
		"smtp without":           {"smtp", [][2]string{{"", "220 ready\r\n"}, {ehlo, "250-mx\r\n250 SIZE 1\r\n"}}, ErrNotOffered.Error()},
		"smtp refuses":           {"submission", [][2]string{{"", "220 ready\r\n"}, {ehlo, "250 starttls\r\n"}, {"STARTTLS\r\n", "454 not now\r\n"}}, ErrNotOffered.Error()},
		"smtp turns us away":     {"smtp", [][2]string{{"", "554 go away\r\n"}}, `the server answered "554 go away"`},
		"smtp injects":           {"smtp", [][2]string{{"", "220 ready\r\n"}, {ehlo, "250 STARTTLS\r\n"}, {"STARTTLS\r\n", "220 go\r\n250 injected\r\n"}}, "the server sent data before the TLS handshake"},
		"imap":                   {"imap", [][2]string{{"", "* OK ready\r\n"}, {"a1 STARTTLS\r\n", "* note\r\na1 OK begin\r\n"}}, ""},
		"imap without":           {"imap", [][2]string{{"", "* OK ready\r\n"}, {"a1 STARTTLS\r\n", "a1 BAD what\r\n"}}, ErrNotOffered.Error()},
		"pop3":                   {"pop3", [][2]string{{"", "+OK ready\r\n"}, {"STLS\r\n", "+OK go\r\n"}}, ""},
		"pop3 without":           {"pop3", [][2]string{{"", "+OK ready\r\n"}, {"STLS\r\n", "-ERR no\r\n"}}, ErrNotOffered.Error()},
		"ftp":                    {"ftp", [][2]string{{"", "220-Welcome\r\n free text\r\n220 ready\r\n"}, {"AUTH TLS\r\n", "234 go\r\n"}}, ""},
		"ftp without":            {"ftp", [][2]string{{"", "220 ready\r\n"}, {"AUTH TLS\r\n", "530 log in first\r\n"}}, ErrNotOffered.Error()},
		"postgres":               {"postgres", [][2]string{{"\x00\x00\x00\x08\x04\xd2\x16\x2f", "S"}}, ""},
		"postgres without":       {"postgres", [][2]string{{"\x00\x00\x00\x08\x04\xd2\x16\x2f", "N"}}, ErrNotOffered.Error()},
		"not postgres":           {"postgres", [][2]string{{"\x00\x00\x00\x08\x04\xd2\x16\x2f", "H"}}, "not a PostgreSQL server (it answered 'H')"},
		"lmtp":                   {"lmtp", [][2]string{{"", "220 ready\r\n"}, {"LHLO padlockgo.invalid\r\n", "250-mx\r\n250 STARTTLS\r\n"}, {"STARTTLS\r\n", "220 go\r\n"}}, ""},
		"nntp":                   {"nntp", [][2]string{{"", "201 ready\r\n"}, {"STARTTLS\r\n", "382 go\r\n"}}, ""},
		"nntp without":           {"nntp", [][2]string{{"", "200 ready\r\n"}, {"STARTTLS\r\n", "502 no\r\n"}}, ErrNotOffered.Error()},
		"sieve":                  {"sieve", [][2]string{{"", "\"IMPLEMENTATION\" \"x\"\r\n\"STARTTLS\"\r\nOK \"ready\"\r\n"}, {"STARTTLS\r\n", "OK \"go\"\r\n"}}, ""},
		"sieve without":          {"sieve", [][2]string{{"", "\"SASL\" \"PLAIN\"\r\nOK\r\n"}}, ErrNotOffered.Error()},
		"not sieve":              {"sieve", [][2]string{{"", "220 ready\r\n"}}, `the server answered "220 ready"`},
		"xmpp":                   {"xmpp", [][2]string{{stream("client"), features}, {starttls, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"}}, ""},
		"xmpp, long form":        {"xmpp-server", [][2]string{{stream("server"), features}, {starttls, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'></proceed>"}}, ""},
		"xmpp without":           {"xmpp", [][2]string{{stream("client"), "<stream:stream><stream:features></stream:features>"}}, ErrNotOffered.Error()},
		"xmpp refuses":           {"xmpp", [][2]string{{stream("client"), features}, {starttls, "<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"}}, ErrNotOffered.Error()},
		"xmpp, unknown host":     {"xmpp", [][2]string{{stream("client"), "<stream:stream><stream:error><host-unknown/></stream:error>"}}, `the server answered "<stream:error><host-unknown/></stream:error>"`},
		"not xmpp":               {"xmpp", [][2]string{{stream("client"), "HTTP/1.1 400"}}, "this does not look like a server for XMPP"},
		"ldap":                   {"ldap", [][2]string{{ldap, "\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"}}, ""},
		"ldap, Active Directory": {"ldap", [][2]string{{ldap, "\x30\x84\x00\x00\x00\x10\x02\x01\x01\x78\x84\x00\x00\x00\x07\x0a\x01\x00\x04\x00\x04\x00"}}, ""},
		"ldap without":           {"ldap", [][2]string{{ldap, "\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x02\x04\x00\x04\x00"}}, ErrNotOffered.Error()},
		"not ldap":               {"ldap", [][2]string{{ldap, "HTTP"}}, "this does not look like a server for LDAP"},
		"ldap, absurd length":    {"ldap", [][2]string{{ldap, "\x30\x84\x7f\xff\xff\xff"}}, "the server announced an answer that is too long"},
		"rdp":                    {"rdp", [][2]string{{rdp, "\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x1f\x08\x00\x02\x00\x00\x00"}}, ""},
		"rdp refuses":            {"rdp", [][2]string{{rdp, "\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x03\x00\x08\x00\x02\x00\x00\x00"}}, ErrNotOffered.Error()},
		"rdp, old encryption":    {"rdp", [][2]string{{rdp, "\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x00\x08\x00\x00\x00\x00\x00"}}, ErrNotOffered.Error()},
		"rdp, very old":          {"rdp", [][2]string{{rdp, "\x03\x00\x00\x0b\x06\xd0\x00\x00\x12\x34\x00"}}, ErrNotOffered.Error()},
		"not rdp":                {"rdp", [][2]string{{rdp, "SSH-2.0"}}, "this does not look like a server for RDP"},
		"rdp, nonsense length":   {"rdp", [][2]string{{rdp, "\x03\x00\x00\x01"}}, "the server announced an answer that is too long"},
		"irc":                    {"irc", [][2]string{{"CAP LS\r\n", ":irc.example NOTICE * :*** Looking up your host\r\n:irc.example CAP * LS :multi-prefix tls\r\n"}, {"STARTTLS\r\n", ":irc.example 670 * :STARTTLS successful\r\n"}}, ""},
		"irc, long list":         {"irc", [][2]string{{"CAP LS\r\n", "CAP * LS * :a tls\r\nCAP * LS :b\r\n"}, {"STARTTLS\r\n", "NOTICE AUTH :hm\r\n670 you :go\r\n"}}, ""},
		"irc, ping first":        {"irc", [][2]string{{"CAP LS\r\n", "PING :12ab\r\n"}, {"PONG :12ab\r\n", ":x CAP * LS :tls\r\n"}, {"STARTTLS\r\n", ":x 670 * :go\r\n"}}, ""},
		"irc without CAP":        {"irc", [][2]string{{"CAP LS\r\n", ":x 421 * CAP :Unknown command\r\n"}, {"STARTTLS\r\n", ":x 670 * :go\r\n"}}, ""},
		"irc without":            {"irc", [][2]string{{"CAP LS\r\n", ":x CAP * LS :multi-prefix sasl\r\n"}}, ErrNotOffered.Error()},
		"irc, old, without":      {"irc", [][2]string{{"CAP LS\r\n", ":x 451 * CAP :Register first\r\n"}, {"STARTTLS\r\n", ":x 451 * STARTTLS :Register first\r\n"}}, ErrNotOffered.Error()},
		"irc refuses":            {"irc", [][2]string{{"CAP LS\r\n", ":x CAP * LS :tls\r\n"}, {"STARTTLS\r\n", ":x 691 * :no key\r\n"}}, ErrNotOffered.Error()},
		"irc turns us away":      {"irc", [][2]string{{"CAP LS\r\n", "ERROR :Closing Link: throttled\r\n"}}, `the server answered "ERROR :Closing Link: throttled"`},
		"not irc":                {"irc", [][2]string{{"CAP LS\r\n", "HTTP/1.1 400 Bad Request\r\n"}}, "this does not look like a server for IRC"},
		"mysql":                  {"mysql", [][2]string{{"", hello}, {sslRequest, ""}}, ""},
		"mysql without":          {"mysql", [][2]string{{"", strings.Replace(hello, "\xff\xff\x2d", "\xff\xf7\x2d", 1)}}, ErrNotOffered.Error()},
		"mysql blocks us":        {"mysql", [][2]string{{"", "\x0b\x00\x00\x00\xff\x69\x04#HY000no"}}, `the server turns this address away: "no"`},
		"mysql, too short":       {"mysql", [][2]string{{"", "\x03\x00\x00\x00\x0a8\x00"}}, "this does not look like a server for MySQL"},
		"mysql, nothing":         {"mysql", [][2]string{{"", "\x00\x00\x00\x00"}}, "this does not look like a server for MySQL"},
		"not mysql":              {"mysql", [][2]string{{"", "HTTP/1.1 400"}}, "the server announced an answer that is too long"},
		"a line without an end":  {"smtp", [][2]string{{"", long}}, "the server sent a line that is too long"},
		"an answer without end":  {"smtp", [][2]string{{"", strings.Repeat("220-x\r\n", 200)}}, "the server's answer never ends"},
		"closes the connection":  {"pop3", [][2]string{{"", ""}}, "EOF"},
		"http instead of a mail": {"smtp", [][2]string{{"", "HTTP/1.1 400 Bad Request\r\n"}}, `the server answered "HTTP/1.1 400 Bad Request"`},
	} {
		t.Run(name, func(t *testing.T) {
			steps := tc.steps
			c := dialogue(t, steps)
			if tc.want == "EOF" {
				a, b := net.Pipe()
				b.Close()
				c = a
			}
			err := Start(c, tc.scheme, "example.com")
			if (err == nil) != (tc.want == "") || err != nil && err.Error() != tc.want {
				t.Errorf("%v, want %q", err, tc.want)
			}
			if tc.want == ErrNotOffered.Error() && !errors.Is(err, ErrNotOffered) {
				t.Error("not ErrNotOffered")
			}
		})
	}
}
