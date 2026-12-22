package tlswire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"os"
	"syscall"
	"time"
)

// Outcome is what a server did with a ClientHello.
type Outcome int

const (
	// Accepted: it answered with a ServerHello (or asked for a retry).
	Accepted Outcome = iota
	// Refused: it answered with an alert, a clear no.
	Refused
	// Dropped: it closed or reset the connection. Some servers say no that
	// way, but so does an overloaded one, so this needs a control handshake.
	Dropped
	// Silent: no answer in time.
	Silent
	// NotTLS: it answered with something else.
	NotTLS
)

func (o Outcome) String() string {
	return [...]string{"accepted", "refused", "dropped", "silent", "not TLS"}[o]
}

// Reply is the server's first answer.
type Reply struct {
	Outcome Outcome
	// Alert is the code of a refusal, e.g. 40 for handshake_failure.
	Alert byte
	// Plain is the start of an answer that is not TLS.
	Plain string

	Version     uint16
	Suite       uint16
	Compression byte
	// Retry is set for a TLS 1.3 HelloRetryRequest.
	Retry bool
	// Group is the group the server chose, if it said so.
	Group uint16
	// DHBits is the size of the Diffie-Hellman prime (TLS 1.2 and older).
	DHBits  int
	DHPrime []byte
	// ExportRSABits is the size of a temporary EXPORT key.
	ExportRSABits         int
	SecureRenegotiation   bool
	ExtendedMasterSecret  bool
	EncryptThenMAC        bool
	Certificates          [][]byte // DER, as sent; TLS 1.2 and older only
	NameWarning           bool     // the server doesn't know the SNI name
	ServerHelloExtensions []uint16
}

var retryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

const (
	maxRecord  = 1<<14 + 2048
	maxMessage = 256 << 10 // a certificate chain never needs more
)

// Ask sends hello and reads the answer until deadline. Only a failure to send
// is an error; everything the server does is a Reply.
func Ask(conn net.Conn, hello Hello, deadline time.Time) (Reply, error) {
	if err := conn.SetDeadline(deadline); err != nil {
		return Reply{}, err
	}
	if _, err := conn.Write(hello.Marshal()); err != nil {
		if out, ok := dropped(err); ok {
			return Reply{Outcome: out}, nil
		}
		return Reply{}, err
	}
	if hello.Version == SSL20 {
		return readSSL2(conn)
	}
	return read(conn, hello.Version)
}

// read parses the server's first flight.
func read(r io.Reader, offered uint16) (Reply, error) {
	var reply Reply
	var hs bytes.Buffer
	got := false
	for {
		var head [5]byte
		if n, err := io.ReadFull(r, head[:]); err != nil {
			if got {
				return reply, nil // enough was said before the connection ended
			}
			if n > 0 && head[0] != 21 && head[0] != 22 {
				return Reply{Outcome: NotTLS, Plain: printable(head[:n])}, nil
			}
			return ended(err)
		}
		size := int(binary.BigEndian.Uint16(head[3:]))
		if (head[0] != 21 && head[0] != 22) || head[1] != 3 || size > maxRecord {
			if got {
				return reply, nil
			}
			rest := make([]byte, 80)
			n, _ := io.ReadAtLeast(r, rest, 1)
			return Reply{Outcome: NotTLS, Plain: printable(append(head[:], rest[:n]...))}, nil
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(r, body); err != nil {
			if got {
				return reply, nil
			}
			return ended(err)
		}
		if head[0] == 21 {
			if got {
				return reply, nil
			}
			if len(body) < 2 {
				return Reply{Outcome: Refused}, nil
			}
			// unrecognized_name as a warning: the handshake goes on.
			if body[0] == 1 && body[1] == 112 {
				reply.NameWarning = true
				continue
			}
			return Reply{Outcome: Refused, Alert: body[1], NameWarning: reply.NameWarning}, nil
		}
		if hs.Len()+len(body) > maxMessage {
			return reply, nil
		}
		hs.Write(body)
		for {
			b := hs.Bytes()
			if len(b) < 4 {
				break
			}
			n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
			if n > maxMessage {
				return Reply{Outcome: NotTLS, Plain: "handshake message too large"}, nil
			}
			if len(b) < 4+n {
				break
			}
			msg := bytes.Clone(b[4 : 4+n])
			kind := b[0]
			hs.Next(4 + n)
			switch {
			case kind == 2 && !got:
				if !reply.serverHello(msg) {
					return Reply{Outcome: NotTLS, Plain: "malformed ServerHello"}, nil
				}
				got = true
				if reply.Version >= TLS13 {
					return reply, nil // the rest is encrypted
				}
			case kind == 11 && got:
				reply.Certificates = certificates(msg)
			case kind == 12 && got:
				reply.keyExchange(msg)
			case kind == 14 && got:
				return reply, nil // ServerHelloDone
			case !got:
				return Reply{Outcome: NotTLS, Plain: "unexpected handshake message"}, nil
			}
		}
	}
}

func ended(err error) (Reply, error) {
	if out, ok := dropped(err); ok {
		return Reply{Outcome: out}, nil
	}
	return Reply{}, err
}

// dropped turns the error of a broken connection into an outcome.
func dropped(err error) (Outcome, bool) {
	var ne net.Error
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return Silent, true
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET),
		errors.Is(err, syscall.EPIPE), errors.Is(err, syscall.ECONNABORTED), isReset(err):
		return Dropped, true
	}
	return 0, false
}

func (r *Reply) serverHello(b []byte) bool {
	if len(b) < 35 {
		return false
	}
	r.Version = binary.BigEndian.Uint16(b)
	r.Retry = bytes.Equal(b[2:34], retryRandom)
	n := int(b[34])
	b = b[35:]
	if len(b) < n+3 {
		return false
	}
	b = b[n:]
	r.Suite = binary.BigEndian.Uint16(b)
	r.Compression = b[2]
	b = b[3:]
	if len(b) < 2 {
		return true // no extensions
	}
	total := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if total > len(b) {
		return false
	}
	b = b[:total]
	for len(b) >= 4 {
		id, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			return false
		}
		data := b[4 : 4+n]
		b = b[4+n:]
		r.ServerHelloExtensions = append(r.ServerHelloExtensions, id)
		switch id {
		case 0xff01:
			r.SecureRenegotiation = true
		case 22:
			r.EncryptThenMAC = true
		case 23:
			r.ExtendedMasterSecret = true
		case 43:
			if len(data) == 2 {
				r.Version = binary.BigEndian.Uint16(data)
			}
		case 51:
			if len(data) >= 2 {
				r.Group = binary.BigEndian.Uint16(data)
			}
		}
	}
	return true
}

func certificates(b []byte) [][]byte {
	if len(b) < 3 {
		return nil
	}
	b = b[3:]
	var out [][]byte
	for len(b) >= 3 {
		n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		if len(b) < 3+n {
			break
		}
		out = append(out, bytes.Clone(b[3:3+n]))
		b = b[3+n:]
	}
	return out
}

// keyExchange reads the public parameters of a ServerKeyExchange.
func (r *Reply) keyExchange(b []byte) {
	first := func() []byte {
		if len(b) < 2 {
			return nil
		}
		n := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+n {
			return nil
		}
		return bytes.Clone(b[2 : 2+n])
	}
	switch s := Lookup(r.Suite); s.Kx {
	case "DHE", "DH_anon":
		r.DHPrime = first()
		r.DHBits = bitLen(r.DHPrime)
	case "ECDHE", "ECDH_anon":
		if len(b) >= 3 && b[0] == 3 {
			r.Group = binary.BigEndian.Uint16(b[1:])
		}
	case "RSA":
		if s.Export {
			r.ExportRSABits = bitLen(first())
		}
	}
}

func bitLen(b []byte) int {
	b = bytes.TrimLeft(b, "\x00")
	if len(b) == 0 {
		return 0
	}
	return 8*(len(b)-1) + bits.Len8(b[0])
}

func printable(b []byte) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == '\r' || c == '\n' {
			break
		}
		if c >= 0x20 && c < 0x7f {
			out = append(out, c)
		}
	}
	return string(out)
}

// AlertName is the RFC 8446 name of an alert.
func AlertName(code byte) string {
	switch code {
	case 0:
		return "close_notify"
	case 10:
		return "unexpected_message"
	case 40:
		return "handshake_failure"
	case 42:
		return "bad_certificate"
	case 47:
		return "illegal_parameter"
	case 50:
		return "decode_error"
	case 51:
		return "decrypt_error"
	case 70:
		return "protocol_version"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	case 86:
		return "inappropriate_fallback"
	case 109:
		return "missing_extension"
	case 110:
		return "unsupported_extension"
	case 112:
		return "unrecognized_name"
	case 116:
		return "certificate_required"
	case 120:
		return "no_application_protocol"
	}
	return fmt.Sprintf("alert %d", code)
}
