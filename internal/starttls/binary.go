package starttls

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Aycan214/padlockgo/internal/i18n"
)

// maxPacket bounds an answer that states its own length.
const maxPacket = 16 << 10

func (c *talk) read(n int) ([]byte, error) {
	if n < 0 || n > maxPacket {
		return nil, errors.New(i18n.T("the server announced an answer that is too long"))
	}
	b := make([]byte, n)
	_, err := io.ReadFull(c.r, b)
	return b, err
}

func reader(b []byte) *bufio.Reader { return bufio.NewReader(bytes.NewReader(b)) }

func not(protocol string) error {
	return fmt.Errorf(i18n.T("this does not look like a server for %s"), protocol)
}

// sieve reads the greeting of ManageSieve (RFC 5804): one capability per
// line, then OK.
func (c *talk) sieve() error {
	found := false
	for range maxLines {
		line, err := c.line()
		if err != nil {
			return err
		}
		switch up := strings.ToUpper(line); {
		case strings.HasPrefix(up, "OK"):
			if !found {
				return ErrNotOffered
			}
			return nil
		case strings.HasPrefix(up, `"STARTTLS"`):
			found = true
		case !strings.HasPrefix(up, `"`):
			return unexpected(line)
		}
	}
	return errors.New(i18n.T("the server's answer never ends"))
}

// mysql reads the greeting of a MySQL or MariaDB server and sends the short
// SSLRequest instead of a login.
func (c *talk) mysql() error {
	head, err := c.read(4)
	if err != nil {
		return err
	}
	b, err := c.read(int(head[0]) | int(head[1])<<8 | int(head[2])<<16)
	if err != nil {
		return err
	}
	if len(b) > 3 && b[0] == 0xff { // an error: this address is blocked or unknown
		text := string(b[3:])
		if text[0] == '#' && len(text) > 6 {
			text = text[6:] // the SQL state
		}
		return Away{text[:min(len(text), 200)]}
	}
	// Protocol 10, version, 0, thread (4), scramble (8), 0, capabilities.
	end := bytes.IndexByte(b, 0)
	if end < 1 || b[0] != 10 || len(b) < end+16 {
		return not("MySQL")
	}
	const ssl = 0x0800
	if binary.LittleEndian.Uint16(b[end+14:])&ssl == 0 {
		return ErrNotOffered
	}
	req := make([]byte, 36)
	req[0], req[3] = 32, 1
	binary.LittleEndian.PutUint32(req[4:], ssl|0x0200|0x8000|0x80000) // protocol 4.1, current logins
	binary.LittleEndian.PutUint32(req[8:], 1<<24)                     // largest packet
	req[12] = 33                                                      // UTF-8
	_, err = c.conn.Write(req)
	return err
}

// irc asks for the capabilities first: some servers say nothing at all to a
// STARTTLS they don't know. A server without CAP is just asked.
func (c *talk) irc() error {
	cmd, args, err := c.numeric("CAP LS", "CAP")
	if err != nil {
		return err
	}
	for more := cmd == "CAP"; more; {
		// "* LS * :first part" continues, "* LS :last part" does not.
		head, list, _ := strings.Cut(args, ":")
		if slices.ContainsFunc(strings.Fields(list), func(s string) bool { return strings.EqualFold(s, "tls") }) {
			break
		}
		if !strings.HasSuffix(strings.TrimSpace(head), "LS *") {
			return ErrNotOffered
		}
		if _, args, err = c.numeric("", "CAP"); err != nil {
			return err
		}
	}
	switch cmd, _, err = c.numeric("STARTTLS", "670"); {
	case err != nil:
		return err
	case cmd != "670":
		return ErrNotOffered
	}
	return nil
}

// numeric sends cmd and waits for the message want or an error number. What
// the server tells everybody at the start is skipped.
func (c *talk) numeric(cmd, want string) (got, args string, err error) {
	if cmd != "" {
		if err := c.send(cmd); err != nil {
			return "", "", err
		}
	}
	for range maxLines {
		line, err := c.line()
		if err != nil {
			return "", "", err
		}
		rest := line
		if strings.HasPrefix(rest, ":") {
			_, rest, _ = strings.Cut(rest, " ")
		}
		got, args, _ := strings.Cut(rest, " ")
		switch got = strings.ToUpper(got); {
		case got == want, len(got) == 3 && (got[0] == '4' || got == "691") && strings.Trim(got, "0123456789") == "":
			return got, args, nil
		case got == "PING":
			if err := c.send("PONG " + args); err != nil {
				return "", "", err
			}
		case got == "ERROR":
			return "", "", unexpected(line)
		case got == "NOTICE", got == "CAP", len(got) == 3 && strings.Trim(got, "0123456789") == "":
		default:
			return "", "", not("IRC")
		}
	}
	return "", "", errors.New(i18n.T("the server's answer never ends"))
}

// xmpp opens a stream (RFC 6120, section 5) and asks for TLS in it.
func (c *talk) xmpp(scheme, host string) error {
	space := "jabber:client"
	if scheme == "xmpp-server" {
		space = "jabber:server"
	}
	var to strings.Builder
	xml.EscapeText(&to, []byte(host))
	if _, err := fmt.Fprintf(c.conn, "<?xml version='1.0'?><stream:stream to='%s' xmlns='%s' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>", &to, space); err != nil {
		return err
	}
	features, err := c.until("</stream:features>")
	if err != nil {
		return err
	}
	if !strings.Contains(features, "urn:ietf:params:xml:ns:xmpp-tls") {
		return ErrNotOffered
	}
	if _, err := c.conn.Write([]byte("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")); err != nil {
		return err
	}
	answer, err := c.until(">")
	if err != nil {
		return err
	}
	if !strings.Contains(answer, "<proceed") {
		return ErrNotOffered
	}
	if !strings.HasSuffix(answer, "/>") {
		_, err = c.until("</proceed>")
	}
	return err
}

// until reads up to and including end. A server that closes the stream has
// said why in it.
func (c *talk) until(end string) (string, error) {
	var b strings.Builder
	for b.Len() < maxPacket {
		x, err := c.r.ReadByte()
		if err != nil {
			return "", err
		}
		b.WriteByte(x)
		s := b.String()
		switch {
		case strings.HasSuffix(s, end):
			return s, nil
		case strings.HasSuffix(s, "</stream:error>"):
			return "", unexpected(s[strings.LastIndex(s, "<stream:error"):])
		case b.Len() == 1 && x != '<':
			return "", not("XMPP")
		}
	}
	return "", errors.New(i18n.T("the server announced an answer that is too long"))
}

// ldap sends the StartTLS operation (RFC 4511, section 4.14).
func (c *talk) ldap() error {
	const oid = "1.3.6.1.4.1.1466.20037"
	if _, err := c.conn.Write(append([]byte{0x30, 0x1D, 2, 1, 1, 0x77, 0x18, 0x80, 0x16}, oid...)); err != nil {
		return err
	}
	body, err := c.element(0x30)
	if err != nil {
		return err
	}
	// The message number, then the answer (tag 0x78) with its result code.
	d := &talk{r: reader(body)}
	if _, err := d.element(2); err != nil {
		return not("LDAP")
	}
	answer, err := d.element(0x78)
	if err != nil {
		return not("LDAP")
	}
	if code, err := (&talk{r: reader(answer)}).element(10); err != nil {
		return not("LDAP")
	} else if len(code) != 1 || code[0] != 0 {
		return ErrNotOffered
	}
	return nil
}

// element reads one BER element with the given tag and returns its content.
func (c *talk) element(tag byte) ([]byte, error) {
	head, err := c.read(2)
	if err != nil {
		return nil, err
	}
	if head[0] != tag {
		return nil, not("LDAP")
	}
	n := int(head[1])
	if n >= 0x80 { // the length of the length; Active Directory always uses 4
		size, err := c.read(n & 0x7F)
		if err != nil {
			return nil, err
		}
		if len(size) == 0 || len(size) > 4 {
			return nil, not("LDAP")
		}
		n = 0
		for _, x := range size {
			n = n<<8 | int(x)
		}
	}
	return c.read(n)
}

// rdp asks for TLS in the first packet of a remote desktop connection
// (MS-RDPBCGR, section 2.2.1.1).
func (c *talk) rdp() error {
	request := []byte{3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}
	if _, err := c.conn.Write(request); err != nil {
		return err
	}
	head, err := c.read(4)
	if err != nil {
		return err
	}
	if head[0] != 3 {
		return not("RDP")
	}
	b, err := c.read(int(binary.BigEndian.Uint16(head[2:])) - 4)
	if err != nil {
		return err
	}
	switch {
	case len(b) < 7 || b[1] != 0xD0:
		return not("RDP")
	case len(b) < 15 || b[7] != 2 || b[11] == 0:
		return ErrNotOffered // no answer to the question, a refusal, or the old encryption of RDP
	}
	return nil
}
