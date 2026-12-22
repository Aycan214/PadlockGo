// Package starttls asks a server that begins in plain text to switch to TLS.
package starttls

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/Aycan214/padlockgo/internal/i18n"
)

// Ports are the usual ports per scheme.
var Ports = map[string]int{
	"https": 443, "tls": 443, "smtp": 25, "submission": 587, "lmtp": 24, "imap": 143, "pop3": 110, "sieve": 4190, "nntp": 119, "ftp": 21,
	"ldap": 389, "xmpp": 5222, "xmpp-server": 5269, "rdp": 3389, "postgres": 5432, "irc": 6667, "mysql": 3306,
}

// Direct are the schemes that speak TLS from the first byte, with their ports.
var Direct = map[string]int{"smtps": 465, "imaps": 993, "pop3s": 995, "ldaps": 636, "ftps": 990, "ircs": 6697}

// Needed reports whether scheme starts in plain text.
func Needed(scheme string) bool { return scheme != "https" && scheme != "tls" && Ports[scheme] != 0 }

// ErrNotOffered means that the server speaks the protocol but has no TLS.
var ErrNotOffered = errors.New(i18n.N("the server does not offer STARTTLS"))

// Away means that the server has no conversation with this address at all.
type Away struct{ Text string }

func (a Away) Error() string { return i18n.Tf("the server turns this address away: %q", a.Text) }

// maxLine and maxLines bound what an unknown server may send before TLS.
const (
	maxLine  = 2048
	maxLines = 100
)

// Start runs the plain-text part. After it the next byte belongs to TLS. The
// caller sets the deadline. XMPP servers want to know which host is meant.
func Start(conn net.Conn, scheme, host string) error {
	c := &talk{conn: conn, r: bufio.NewReaderSize(conn, maxLine)}
	switch scheme {
	case "smtp", "submission", "lmtp":
		if _, err := c.reply("220"); err != nil {
			return err
		}
		hello := "EHLO padlockgo.invalid"
		if scheme == "lmtp" {
			hello = "LHLO padlockgo.invalid"
		}
		lines, err := c.ask(hello, "250")
		if err != nil {
			return err
		}
		if !has(lines, "STARTTLS") {
			return ErrNotOffered
		}
		if _, err := c.ask("STARTTLS", "220"); err != nil {
			return offered(err)
		}
	case "imap":
		if line, err := c.line(); err != nil {
			return err
		} else if !strings.HasPrefix(line, "* ") {
			return unexpected(line)
		}
		if err := c.send("a1 STARTTLS"); err != nil {
			return err
		}
		for range maxLines {
			line, err := c.line()
			if err != nil {
				return err
			}
			if rest, ok := strings.CutPrefix(line, "a1 "); ok {
				if !strings.HasPrefix(strings.ToUpper(rest), "OK") {
					return ErrNotOffered
				}
				return c.clean()
			}
		}
		return errors.New(i18n.T("the server never answered STARTTLS"))
	case "pop3":
		if _, err := c.pop(""); err != nil {
			return err
		}
		if _, err := c.pop("STLS"); err != nil {
			return offered(err)
		}
	case "ftp":
		if _, err := c.reply("220"); err != nil {
			return err
		}
		if _, err := c.ask("AUTH TLS", "234"); err != nil {
			return offered(err)
		}
	case "nntp":
		if line, err := c.line(); err != nil {
			return err
		} else if !strings.HasPrefix(line, "20") {
			return unexpected(line)
		}
		if _, err := c.ask("STARTTLS", "382"); err != nil {
			return offered(err)
		}
	case "sieve":
		if err := c.sieve(); err != nil {
			return err
		}
		if err := c.send("STARTTLS"); err != nil {
			return err
		}
		if line, err := c.line(); err != nil {
			return err
		} else if !strings.HasPrefix(line, "OK") {
			return ErrNotOffered
		}
	case "mysql":
		if err := c.mysql(); err != nil {
			return err
		}
	case "irc":
		if err := c.irc(); err != nil {
			return err
		}
	case "xmpp", "xmpp-server":
		if err := c.xmpp(scheme, host); err != nil {
			return err
		}
	case "ldap":
		if err := c.ldap(); err != nil {
			return err
		}
	case "rdp":
		if err := c.rdp(); err != nil {
			return err
		}
	case "postgres":
		// SSLRequest: length 8, code 80877103. The answer is one byte.
		if _, err := conn.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
			return err
		}
		var b [1]byte
		if _, err := io.ReadFull(c.r, b[:]); err != nil {
			return err
		}
		switch b[0] {
		case 'S':
		case 'N':
			return ErrNotOffered
		default:
			return fmt.Errorf(i18n.T("not a PostgreSQL server (it answered %q)"), b[0])
		}
	default:
		return fmt.Errorf(i18n.T("unknown protocol %q"), scheme)
	}
	return c.clean()
}

type talk struct {
	conn net.Conn
	r    *bufio.Reader
}

// refusal is an answer with another code than the one that was expected.
type refusal struct{ line string }

func (r refusal) Error() string { return i18n.Tf("the server answered %q", r.line) }

func unexpected(line string) error {
	if len(line) > 80 {
		line = line[:80]
	}
	return refusal{line}
}

// offered turns a refusal of the TLS command into ErrNotOffered.
func offered(err error) error {
	var r refusal
	if errors.As(err, &r) {
		return ErrNotOffered
	}
	return err
}

func (c *talk) send(cmd string) error {
	_, err := c.conn.Write([]byte(cmd + "\r\n"))
	return err
}

func (c *talk) line() (string, error) {
	b, err := c.r.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return "", errors.New(i18n.T("the server sent a line that is too long"))
		}
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// reply reads an answer of one or more lines ("250-..." continues).
func (c *talk) reply(code string) ([]string, error) {
	var lines []string
	for range maxLines {
		line, err := c.line()
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(line, code) {
			// FTP servers may put free text between the first and last line.
			if len(lines) > 0 && !(len(line) > 3 && line[0] >= '4' && line[0] <= '5') {
				continue
			}
			return nil, unexpected(line)
		}
		lines = append(lines, line)
		if len(line) == len(code) || line[len(code)] != '-' {
			return lines, nil
		}
	}
	return nil, errors.New(i18n.T("the server's answer never ends"))
}

func (c *talk) ask(cmd, code string) ([]string, error) {
	if err := c.send(cmd); err != nil {
		return nil, err
	}
	return c.reply(code)
}

func (c *talk) pop(cmd string) (string, error) {
	if cmd != "" {
		if err := c.send(cmd); err != nil {
			return "", err
		}
	}
	line, err := c.line()
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(line, "+OK") {
		return "", unexpected(line)
	}
	return line, nil
}

// clean makes sure that nothing is left in the buffer: bytes sent before the
// handshake would otherwise be lost, and could be an injection.
func (c *talk) clean() error {
	if c.r.Buffered() > 0 {
		return errors.New(i18n.T("the server sent data before the TLS handshake"))
	}
	return nil
}

func has(lines []string, word string) bool {
	for _, l := range lines {
		if len(l) > 4 && strings.EqualFold(strings.TrimSpace(l[4:]), word) {
			return true
		}
	}
	return false
}
