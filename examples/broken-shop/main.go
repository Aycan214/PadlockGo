// Command broken-shop runs four small HTTPS servers on this computer to try
// PadlockGo on. One is fine. The others have an expired certificate, one that
// is about to expire, and versions of TLS that no browser accepts anymore.
//
//	go run ./examples/broken-shop
//	padlockgo --hosts-file broken-shop.txt --ca-file broken-shop-ca.pem
//
// It writes those two files and removes them when you stop it with Ctrl+C.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"
)

const (
	hostsFile = "broken-shop.txt"
	caFile    = "broken-shop-ca.pem"
	day       = 24 * time.Hour
)

type signer struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func main() {
	root := newCA("Broken Shop Root", nil)
	inter := newCA("Broken Shop CA", root)

	servers := []struct {
		name, port string
		left       time.Duration // until the certificate expires
		oldest     uint16
	}{
		{"www.shop.localhost", "8441", 75 * day, tls.VersionTLS12},
		{"api.shop.localhost", "8442", 4 * day, tls.VersionTLS12},
		{"pay.shop.localhost", "8443", -2 * day, tls.VersionTLS12},
		{"old.shop.localhost", "8444", 60 * day, tls.VersionTLS10},
	}
	var hosts strings.Builder
	for _, s := range servers {
		cert := leaf(s.name, inter, s.left)
		cert.Certificate = append(cert.Certificate, inter.cert.Raw)
		listener, err := tls.Listen("tcp", "127.0.0.1:"+s.port, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: s.oldest, NextProtos: []string{"h2", "http/1.1"}})
		check(err)
		server := &http.Server{ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
			fmt.Fprintln(w, "Welcome to the broken shop.")
		})}
		go func() { check(server.Serve(listener)) }()
		fmt.Fprintf(&hosts, "https://%s:%s\n", s.name, s.port)
	}
	check(os.WriteFile(hostsFile, []byte(hosts.String()), 0o644))
	check(os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw}), 0o644))

	fmt.Printf("Four servers are running. In a second terminal:\n\n  padlockgo --hosts-file %s --ca-file %s\n\nCtrl+C stops them.\n", hostsFile, caFile)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	<-stop
	os.Remove(hostsFile)
	os.Remove(caFile)
}

// newCA makes a CA certificate; without a parent it signs itself.
func newCA(name string, parent *signer) *signer {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	check(err)
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: name, Organization: []string{"Broken Shop"}}, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: time.Now().Add(-365 * day), NotAfter: time.Now().Add(5 * 365 * day), BasicConstraintsValid: true, IsCA: true,
	}
	if parent == nil {
		parent = &signer{template, key}
	}
	return &signer{issue(template, parent, key), key}
}

// leaf makes a 90-day server certificate; left is negative for an expired one.
func leaf(name string, ca *signer, left time.Duration) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	cert := issue(&x509.Certificate{
		Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: time.Now().Add(left - 90*day), NotAfter: time.Now().Add(left),
	}, ca, key)
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}
}

func issue(template *x509.Certificate, ca *signer, key *ecdsa.PrivateKey) *x509.Certificate {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	check(err)
	template.SerialNumber = serial
	public, err := key.PublicKey.Bytes()
	check(err)
	id := sha256.Sum256(public)
	template.SubjectKeyId = id[:20]
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	check(err)
	cert, err := x509.ParseCertificate(der)
	check(err)
	return cert
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
