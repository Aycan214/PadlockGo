// Command clients waits for TLS clients and prints what each one offers in
// its first message, one JSON object per line. The entries "recorded" in
// internal/clients/clients.json come from here:
//
//	go run ./test/clients -listen 0.0.0.0:4433
//	docker run --rm eclipse-temurin:21-jre ... https://host:4433/
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"
)

// Hello is the part of a ClientHello that decides whether a server fits.
type Hello struct {
	Versions   []string `json:"versions"`
	Suites     []string `json:"suites"`
	Groups     []string `json:"groups"`
	Signatures []string `json:"signatures"`
	Name       string   `json:"name,omitempty"`
}

func main() {
	addr := flag.String("listen", "127.0.0.1:4433", "address")
	flag.Parse()
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	out := json.NewEncoder(os.Stdout)
	out.SetEscapeHTML(false)
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if h, err := read(c); err != nil {
			log.Print(err)
		} else {
			out.Encode(h)
		}
		c.Write([]byte{21, 3, 1, 0, 2, 2, 40}) // handshake_failure
		c.Close()
	}
}

// read collects the records of one ClientHello.
func read(r io.Reader) (*Hello, error) {
	var msg []byte
	for len(msg) < 4 || len(msg) < 4+(int(msg[1])<<16|int(msg[2])<<8|int(msg[3])) {
		var head [5]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return nil, err
		}
		if head[0] != 22 {
			return nil, fmt.Errorf("not a handshake: %x", head)
		}
		part := make([]byte, binary.BigEndian.Uint16(head[3:]))
		if _, err := io.ReadFull(r, part); err != nil {
			return nil, err
		}
		msg = append(msg, part...)
	}
	return parse(msg[4:])
}

func parse(b []byte) (h *Hello, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("the ClientHello is cut off")
		}
	}()
	take := func(n int) []byte { v := b[:n]; b = b[n:]; return v }
	list := func(v []byte) (out []string) {
		for ; len(v) >= 2; v = v[2:] {
			if v[0]&0x0f != 0x0a || v[0] != v[1] { // GREASE, RFC 8701
				out = append(out, fmt.Sprintf("%02x%02x", v[0], v[1]))
			}
		}
		return out
	}
	h = &Hello{}
	newest := binary.BigEndian.Uint16(take(2))
	take(32)
	take(int(take(1)[0]))
	h.Suites = list(take(int(binary.BigEndian.Uint16(take(2)))))
	take(int(take(1)[0]))
	if len(b) >= 2 {
		take(2)
	}
	for len(b) >= 4 {
		id := binary.BigEndian.Uint16(take(2))
		data := take(int(binary.BigEndian.Uint16(take(2))))
		switch id {
		case 0:
			h.Name = string(data[5:])
		case 10:
			h.Groups = list(data[2:])
		case 13:
			h.Signatures = list(data[2:])
		case 43:
			h.Versions = list(data[1:])
		}
	}
	if h.Versions == nil { // before TLS 1.3 only the newest one is named
		h.Versions = []string{fmt.Sprintf("<=%04x", newest)}
	}
	return h, nil
}
