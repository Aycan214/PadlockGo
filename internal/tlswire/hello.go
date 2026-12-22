// Package tlswire asks a TLS server questions that crypto/tls can't: does it
// still accept SSL 3.0, an EXPORT cipher, a 1024-bit Diffie-Hellman group? It
// builds a ClientHello, reads the server's first answer and stops there. It
// does no cryptography, so it never completes a handshake.
package tlswire

import (
	"crypto/rand"
	"encoding/binary"
)

// Protocol versions on the wire.
const (
	SSL30 uint16 = 0x0300
	TLS10 uint16 = 0x0301
	TLS11 uint16 = 0x0302
	TLS12 uint16 = 0x0303
	TLS13 uint16 = 0x0304
)

// Hello is a ClientHello that offers exactly one protocol version.
type Hello struct {
	Version uint16
	Suites  []uint16
	Groups  []uint16
	// ServerName is sent as SNI unless it is empty.
	ServerName string
	// Compression offers DEFLATE besides "no compression".
	Compression bool
}

// signatureAlgorithms covers everything a server may want to sign with,
// weak ones included: a refusal must come from the suite or the version.
var signatureAlgorithms = []uint16{
	0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806,
	0x0401, 0x0501, 0x0601, 0x0303, 0x0301, 0x0402, 0x0502, 0x0602, 0x0302, 0x0203, 0x0201, 0x0202,
}

// Marshal builds the TLS record that holds the ClientHello.
func (h Hello) Marshal() []byte {
	if h.Version == SSL20 {
		return helloSSL2()
	}
	legacy := min(h.Version, TLS12)
	body := be16(nil, legacy)
	var random [32]byte
	rand.Read(random[:])
	body = append(body, random[:]...)
	if h.Version == TLS13 {
		// Middlebox compatibility mode: a session ID, as browsers send it.
		var session [32]byte
		rand.Read(session[:])
		body = append(append(body, 32), session[:]...)
	} else {
		body = append(body, 0)
	}

	suites := h.Suites
	if h.Version < TLS13 {
		// TLS_EMPTY_RENEGOTIATION_INFO_SCSV asks for RFC 5746 without an
		// extension, so it also works in SSL 3.0.
		suites = append(append([]uint16{}, suites...), 0x00ff)
	}
	body = be16(body, uint16(2*len(suites)))
	for _, s := range suites {
		body = be16(body, s)
	}
	if h.Compression {
		body = append(body, 2, 1, 0)
	} else {
		body = append(body, 1, 0)
	}

	if h.Version > SSL30 {
		ext := h.extensions()
		// Some old load balancers hang on a ClientHello of 256 to 511 bytes;
		// RFC 7685 pads it over that range.
		if n := 4 + len(body) + 2 + len(ext); n > 0xff && n < 0x200 {
			pad := max(0x200-n-4, 0)
			ext = extension(ext, 21, make([]byte, pad))
		}
		body = append(be16(body, uint16(len(ext))), ext...)
	}

	msg := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	record := []byte{22}
	// The record version of a first ClientHello is TLS 1.0 for compatibility.
	record = be16(record, min(h.Version, TLS10))
	record = be16(record, uint16(len(msg)))
	return append(record, msg...)
}

func (h Hello) extensions() []byte {
	var ext []byte
	if h.ServerName != "" {
		name := be16([]byte{0}, uint16(len(h.ServerName)))
		name = append(name, h.ServerName...)
		ext = extension(ext, 0, append(be16(nil, uint16(len(name))), name...))
	}
	if len(h.Groups) > 0 {
		list := be16(nil, uint16(2*len(h.Groups)))
		for _, g := range h.Groups {
			list = be16(list, g)
		}
		ext = extension(ext, 10, list)
		ext = extension(ext, 11, []byte{1, 0}) // uncompressed points
	}
	if h.Version >= TLS12 {
		list := be16(nil, uint16(2*len(signatureAlgorithms)))
		for _, s := range signatureAlgorithms {
			list = be16(list, s)
		}
		ext = extension(ext, 13, list)
	}
	if h.Version < TLS13 {
		ext = extension(ext, 23, nil) // extended_master_secret
	} else {
		ext = extension(ext, 43, []byte{2, 3, 4}) // supported_versions
		// An empty key_share makes the server name the group it prefers in a
		// HelloRetryRequest (RFC 8446, section 4.2.8), so no key is needed.
		ext = extension(ext, 51, []byte{0, 0})
	}
	return ext
}

func extension(dst []byte, id uint16, data []byte) []byte {
	dst = be16(dst, id)
	dst = be16(dst, uint16(len(data)))
	return append(dst, data...)
}

func be16(dst []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(dst, v) }
