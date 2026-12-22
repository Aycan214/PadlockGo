// Package certfile reads certificates and private keys from files.
package certfile

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

const maxFile = 10 << 20

// File is a certificate file, the server's certificate first.
type File struct {
	Path  string
	Certs []*x509.Certificate
	// KeyMismatch: the private key belongs to another certificate.
	KeyMismatch bool
}

func read(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a folder", path)
	}
	if st.Size() > maxFile {
		return nil, fmt.Errorf("%s is too large for a certificate file", path)
	}
	return os.ReadFile(path)
}

// Certificates reads PEM or DER.
func Certificates(raw []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := raw
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" && b.Type != "X509 CERTIFICATE" && b.Type != "TRUSTED CERTIFICATE" {
			continue // a private key in the same file is not looked at
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d can't be read: %w", len(out)+1, err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		if list, err := x509.ParseCertificates(raw); err == nil && len(list) > 0 {
			return list, nil
		}
		return nil, errors.New("there is no certificate in it (PEM or DER)")
	}
	return out, nil
}

// Load reads a certificate file and, if keyPath is not empty, checks that the
// key belongs to it. Nothing of the key is kept or shown.
func Load(path, keyPath string) (File, error) {
	f := File{Path: path}
	raw, err := read(path)
	if err != nil {
		return f, err
	}
	if f.Certs, err = Certificates(raw); err != nil {
		return f, fmt.Errorf("%s: %w", path, err)
	}
	if keyPath == "" {
		return f, nil
	}
	key, err := read(keyPath)
	if err != nil {
		return f, err
	}
	pub, err := publicKey(key)
	if err != nil {
		return f, fmt.Errorf("%s: %w", keyPath, err)
	}
	have, ok := f.Certs[0].PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	f.KeyMismatch = !ok || !have.Equal(pub)
	return f, nil
}

func publicKey(raw []byte) (crypto.PublicKey, error) {
	der := raw
	for rest := raw; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "ENCRYPTED PRIVATE KEY" || b.Headers["DEK-Info"] != "" {
			return nil, errors.New("the private key is protected by a password; PadlockGo can't open it")
		}
		if b.Type == "PRIVATE KEY" || b.Type == "RSA PRIVATE KEY" || b.Type == "EC PRIVATE KEY" {
			der = b.Bytes
			break
		}
	}
	var key any
	var err error
	if key, err = x509.ParsePKCS8PrivateKey(der); err != nil {
		if key, err = x509.ParsePKCS1PrivateKey(der); err != nil {
			if key, err = x509.ParseECPrivateKey(der); err != nil {
				// The parser's own message could quote the content.
				return nil, errors.New("there is no private key in it (PKCS#8, PKCS#1 or SEC 1)")
			}
		}
	}
	s, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("this kind of private key is not used for TLS")
	}
	return s.Public(), nil
}

// CAs reads the certificates of --ca-file.
func CAs(path string) ([]*x509.Certificate, error) {
	raw, err := read(path)
	if err != nil {
		return nil, err
	}
	list, err := Certificates(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return list, nil
}
