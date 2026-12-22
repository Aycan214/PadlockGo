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
	const ehlo = "EHLO certgate.invalid\r\n"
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
			err := Start(c, tc.scheme)
			if (err == nil) != (tc.want == "") || err != nil && err.Error() != tc.want {
				t.Errorf("%v, want %q", err, tc.want)
			}
			if tc.want == ErrNotOffered.Error() && !errors.Is(err, ErrNotOffered) {
				t.Error("not ErrNotOffered")
			}
		})
	}
}
