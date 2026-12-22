package tlswire

import (
	"crypto/rand"
	"encoding/binary"
	"io"
)

// SSL20 has a message format of its own, older than TLS records.
const SSL20 uint16 = 0x0002

// The cipher kinds of SSL 2.0, three bytes each.
var ssl2Kinds = []byte{
	0x01, 0x00, 0x80, // RC4_128_WITH_MD5
	0x02, 0x00, 0x80, // RC4_128_EXPORT40_WITH_MD5
	0x03, 0x00, 0x80, // RC2_128_CBC_WITH_MD5
	0x04, 0x00, 0x80, // RC2_128_CBC_EXPORT40_WITH_MD5
	0x05, 0x00, 0x80, // IDEA_128_CBC_WITH_MD5
	0x06, 0x00, 0x40, // DES_64_CBC_WITH_MD5
	0x07, 0x00, 0xc0, // DES_192_EDE3_CBC_WITH_MD5
}

func helloSSL2() []byte {
	msg := []byte{1, 0, 2}
	msg = be16(msg, uint16(len(ssl2Kinds)))
	msg = be16(msg, 0)  // no session
	msg = be16(msg, 16) // challenge
	msg = append(msg, ssl2Kinds...)
	var challenge [16]byte
	rand.Read(challenge[:])
	msg = append(msg, challenge[:]...)
	return append([]byte{0x80 | byte(len(msg)>>8), byte(len(msg))}, msg...)
}

// readSSL2 accepts nothing but a complete SERVER-HELLO with at least one
// cipher; a server that offers none can't be used with SSL 2.0.
func readSSL2(r io.Reader) (Reply, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return ended(err)
	}
	size := int(binary.BigEndian.Uint16(head[:]) & 0x7fff)
	if head[0]&0x80 == 0 { // the long header has a padding byte
		size = size&0x3fff + 1
	}
	if size > maxRecord {
		return Reply{Outcome: Refused}, nil
	}
	msg := make([]byte, size)
	if n, err := io.ReadFull(r, msg); err != nil {
		if n > 0 {
			return Reply{Outcome: Refused}, nil // an alert, for example
		}
		return ended(err)
	}
	if head[0]&0x80 == 0 {
		msg = msg[1:]
	}
	if len(msg) < 11 || msg[0] != 4 || binary.BigEndian.Uint16(msg[3:]) != SSL20 {
		return Reply{Outcome: Refused}, nil
	}
	cert, ciphers := int(binary.BigEndian.Uint16(msg[5:])), int(binary.BigEndian.Uint16(msg[7:]))
	if ciphers < 3 || len(msg) < 11+cert+ciphers {
		return Reply{Outcome: Refused}, nil
	}
	reply := Reply{Outcome: Accepted, Version: SSL20}
	if cert > 0 && msg[2] == 1 {
		reply.Certificates = [][]byte{msg[11 : 11+cert]}
	}
	return reply, nil
}
