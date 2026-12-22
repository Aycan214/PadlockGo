package certfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Aycan214/padlockgo/internal/testpki"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, parts ...[]byte) string {
		var b []byte
		for _, p := range parts {
			b = append(b, p...)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	root := testpki.Root("Root", testpki.P384)
	ca := root.CA("CA", testpki.P384)
	ec, rsa := ca.Leaf([]string{"example.com"}), ca.LeafKey(testpki.RSA2048, []string{"example.com"})
	key, rsaKey := write("ec.key", ec.KeyPEM()), write("rsa.key", rsa.KeyPEM())
	for name, tc := range map[string]struct {
		cert, key string
		certs     int
		mismatch  bool
		err       string
	}{
		"chain":           {write("chain.pem", testpki.PEM(ec, ca)), "", 2, false, ""},
		"binary":          {write("cert.der", ec.Cert.Raw), key, 1, false, ""},
		"key in the same": {write("both.pem", ec.KeyPEM(), testpki.PEM(ec, ca)), key, 2, false, ""},
		"RSA":             {write("rsa.pem", testpki.PEM(rsa)), rsaKey, 1, false, ""},
		"wrong key":       {write("wrong.pem", testpki.PEM(ec)), rsaKey, 1, true, ""},
		"swapped order":   {write("swapped.pem", testpki.PEM(ca, ec)), key, 2, true, ""},
		"no certificate":  {key, "", 0, false, "there is no certificate in it"},
		"no key":          {write("c.pem", testpki.PEM(ec)), write("no.key", testpki.PEM(ec)), 1, false, "there is no private key in it"},
		"protected key":   {write("d.pem", testpki.PEM(ec)), write("enc.key", []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")), 1, false, "protected by a password"},
		"missing":         {filepath.Join(dir, "none.pem"), "", 0, false, "none.pem"},
		"folder":          {dir, "", 0, false, "is a folder"},
	} {
		f, err := Load(tc.cert, tc.key)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: %v, want %q", name, err, tc.err)
			}
			continue
		}
		if err != nil || len(f.Certs) != tc.certs || f.KeyMismatch != tc.mismatch {
			t.Errorf("%s: %d certificates, mismatch %v, %v", name, len(f.Certs), f.KeyMismatch, err)
		}
	}
}

// Nothing of a private key may reach an error message.
func TestKeyStaysSecret(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	secret := "MHcCAQEEIHVerySecretContent"
	os.WriteFile(p, []byte("-----BEGIN PRIVATE KEY-----\n"+secret+"\n-----END PRIVATE KEY-----\n"), 0o600)
	c := filepath.Join(t.TempDir(), "c.pem")
	os.WriteFile(c, testpki.PEM(testpki.SelfSigned([]string{"example.com"})), 0o600)
	if _, err := Load(c, p); err == nil || strings.Contains(err.Error(), secret[:8]) {
		t.Error(err)
	}
}
