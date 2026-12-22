package probe

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/tlswire"
)

// These tests run against real OpenSSL servers, 1.0.2 and 3.5:
//
//	sh test/servers/servers.sh up && PADLOCKGO_DOCKER=1 go test ./internal/probe
func dockerEndpoint(t *testing.T, port int) *facts.Endpoint {
	t.Helper()
	return dockerHost(t, "127.0.0.1", port)
}

func dockerHost(t *testing.T, host string, port int) *facts.Endpoint {
	t.Helper()
	if os.Getenv("PADLOCKGO_DOCKER") == "" {
		t.Skip("set PADLOCKGO_DOCKER=1 and run test/servers/servers.sh up")
	}
	t.Parallel()
	p := New(5*time.Second, "padlockgo-test")
	p.PlainPort = 1 // nothing there
	p.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	e := p.Endpoint(context.Background(), facts.Target{Scheme: "tls", Host: host, Port: port, Origin: facts.Given})
	if e.Status != facts.StatusOK {
		t.Fatalf("port %d: %s: %s", port, e.Status, e.Reason)
	}
	for _, g := range e.Gaps {
		t.Errorf("port %d: gap %+v", port, g)
	}
	t.Logf("port %d: %d connections, versions %v, DH %d, curves %x, groups %x", port, e.Connections, e.TLS.Versions, e.TLS.DHBits, e.TLS.Curves12, e.TLS.Groups)
	return e
}

func versions(t *testing.T, e *facts.Endpoint, want ...uint16) {
	t.Helper()
	for _, v := range []uint16{tlswire.SSL20, tlswire.SSL30, tlswire.TLS10, tlswire.TLS11, tlswire.TLS12, tlswire.TLS13} {
		state := facts.No
		if slices.Contains(want, v) {
			state = facts.Yes
		}
		if e.TLS.Versions[v] != state {
			t.Errorf("%s: %s, want %s", tlswire.VersionName(v), e.TLS.Versions[v], state)
		}
	}
}

func names(ids []uint16) []string {
	var out []string
	for _, id := range ids {
		out = append(out, tlswire.Lookup(id).Name)
	}
	return out
}

func TestOpenSSL102Everything(t *testing.T) {
	e := dockerEndpoint(t, 4001)
	versions(t, e, tlswire.SSL30, tlswire.TLS10, tlswire.TLS11, tlswire.TLS12)
	got := e.TLS.Suites[tlswire.TLS12]
	t.Logf("%d suites: %v", len(got), names(got))
	kinds := map[string]bool{}
	for _, id := range got {
		s := tlswire.Lookup(id)
		kinds[s.Enc], kinds[s.Kx] = true, true
		if s.Export {
			kinds["EXPORT"] = true
		}
	}
	for _, k := range []string{"NULL", "RC4", "DES", "3DES", "EXPORT", "DH_anon", "ECDH_anon", "RSA", "DHE", "ECDHE"} {
		if !kinds[k] {
			t.Errorf("%s was not found", k)
		}
	}
	if e.TLS.DHBits == 0 || e.TLS.DHBits > 1024 {
		t.Errorf("DH bits: %d", e.TLS.DHBits)
	}
	if e.TLS.Compression != facts.Yes {
		t.Errorf("compression: %s", e.TLS.Compression)
	}
	if e.TLS.SecureReneg != facts.Yes {
		t.Errorf("secure renegotiation: %s", e.TLS.SecureReneg)
	}
}

func TestOpenSSL102SSL3Only(t *testing.T) {
	e := dockerEndpoint(t, 4002)
	versions(t, e, tlswire.SSL30)
	if e.Leaf() == nil || e.Leaf().Subject.CommonName != "old.test" {
		t.Errorf("the certificate of an SSL 3.0 server was not read: %+v", e.TLS.Chains)
	}
}

func TestOpenSSL102SSL2(t *testing.T) {
	e := dockerEndpoint(t, 4007)
	versions(t, e, tlswire.SSL20)
	if e.Leaf() == nil || e.Leaf().Subject.CommonName != "old.test" {
		t.Errorf("the certificate was not read: %+v", e.TLS.Chains)
	}
}

// SSL 3.0 has no room for the host name: the server answers with the
// certificate of its first site, which says nothing about this one.
func TestOpenSSL102OtherSiteWithoutName(t *testing.T) {
	e := dockerHost(t, "old.test", 4008)
	versions(t, e, tlswire.SSL30, tlswire.TLS10, tlswire.TLS11, tlswire.TLS12)
	if len(e.TLS.Chains) != 1 || e.Leaf().Subject.CommonName != "old.test" {
		t.Errorf("%d chains, %s", len(e.TLS.Chains), e.Leaf().Subject)
	}
}

func TestOpenSSL102StaticRSA(t *testing.T) {
	e := dockerEndpoint(t, 4003)
	versions(t, e, tlswire.TLS10)
	got := e.TLS.Suites[tlswire.TLS10]
	slices.Sort(got)
	if !slices.Equal(got, []uint16{0x000a, 0x002f}) {
		t.Errorf("suites: %v", names(got))
	}
}

func TestOpenSSL102DHE(t *testing.T) {
	e := dockerEndpoint(t, 4004)
	versions(t, e, tlswire.TLS12)
	if e.TLS.DHBits != 2048 || !slices.Equal(e.TLS.Suites[tlswire.TLS12], []uint16{0x009e}) {
		t.Errorf("DH %d, suites %v", e.TLS.DHBits, names(e.TLS.Suites[tlswire.TLS12]))
	}
	if e.Leaf() == nil {
		t.Error("crypto/tls has no DHE; the certificate must come from the raw answer")
	}
}

func TestOpenSSL102SmallKey(t *testing.T) {
	e := dockerEndpoint(t, 4005)
	versions(t, e, tlswire.TLS10, tlswire.TLS11, tlswire.TLS12)
	if e.Leaf() == nil || e.Leaf().SignatureAlgorithm.String() != "SHA1-RSA" {
		t.Errorf("leaf: %+v", e.TLS.Chains)
	}
}

func TestOpenSSL102ExportOnly(t *testing.T) {
	e := dockerEndpoint(t, 4006)
	versions(t, e, tlswire.TLS12)
	for _, id := range e.TLS.Suites[tlswire.TLS12] {
		if !tlswire.Lookup(id).Export {
			t.Errorf("%s is not EXPORT", tlswire.Lookup(id).Name)
		}
	}
	// With a 1024-bit group OpenSSL offers no EXPORT suite with DHE, so the
	// three with a temporary RSA key remain (checked with its own s_client).
	if got := e.TLS.Suites[tlswire.TLS12]; len(got) != 3 {
		t.Errorf("suites %v", names(got))
	}
}

func TestOpenSSL35Defaults(t *testing.T) {
	e := dockerEndpoint(t, 5001)
	versions(t, e, tlswire.TLS12, tlswire.TLS13)
	if e.TLS.PostQuantum != facts.Yes || !slices.Contains(e.TLS.Groups, 0x11ec) || !slices.Contains(e.TLS.Groups, 0x001d) {
		t.Errorf("groups: %x", e.TLS.Groups)
	}
	if !slices.Equal(e.TLS.Suites[tlswire.TLS13], []uint16{0x1301, 0x1302, 0x1303}) && len(e.TLS.Suites[tlswire.TLS13]) != 3 {
		t.Errorf("TLS 1.3 suites: %v", names(e.TLS.Suites[tlswire.TLS13]))
	}
	if len(e.TLS.Chains) != 2 {
		t.Errorf("the server has an ECDSA and an RSA certificate, seen: %d", len(e.TLS.Chains))
	}
	t.Logf("suites: %v", names(e.TLS.Suites[tlswire.TLS12]))
}

func TestOpenSSL35Only13(t *testing.T) {
	versions(t, dockerEndpoint(t, 5002), tlswire.TLS13)
}

func TestOpenSSL35NoPostQuantum(t *testing.T) {
	e := dockerEndpoint(t, 5003)
	versions(t, e, tlswire.TLS13)
	if e.TLS.PostQuantum != facts.No || !slices.Equal(e.TLS.Groups, []uint16{0x001d, 0x0017}) {
		t.Errorf("post-quantum %s, groups %x", e.TLS.PostQuantum, e.TLS.Groups)
	}
}

func TestOpenSSL35CBCOnly(t *testing.T) {
	e := dockerEndpoint(t, 5004)
	versions(t, e, tlswire.TLS12)
	if !slices.Equal(e.TLS.Suites[tlswire.TLS12], []uint16{0xc013}) {
		t.Errorf("suites: %v", names(e.TLS.Suites[tlswire.TLS12]))
	}
}

func TestOpenSSL35OneSuiteOneGroup(t *testing.T) {
	e := dockerEndpoint(t, 5005)
	versions(t, e, tlswire.TLS13)
	if !slices.Equal(e.TLS.Suites[tlswire.TLS13], []uint16{0x1302}) || !slices.Equal(e.TLS.Groups, []uint16{0x11ec}) {
		t.Errorf("suites %v, groups %x", names(e.TLS.Suites[tlswire.TLS13]), e.TLS.Groups)
	}
}

// What a check costs is measured on the servers themselves:
//
//	sh test/servers/databases.sh up && PADLOCKGO_DATABASES=1 go test ./internal/probe -run Databases
func TestDatabasesCountWhatWeSay(t *testing.T) {
	if os.Getenv("PADLOCKGO_DATABASES") == "" {
		t.Skip("set PADLOCKGO_DATABASES=1 and run test/servers/databases.sh up")
	}
	for name, tc := range map[string]struct {
		port   int
		client string
		most   int
		want   []uint16
	}{
		"mariadb": {6001, "mariadb", databaseAim, []uint16{tlswire.TLS12, tlswire.TLS13}},
		"mysql84": {6002, "mysql", databaseAim, []uint16{tlswire.TLS12, tlswire.TLS13}},
		"mysql57": {6003, "mysql", databaseMost, []uint16{tlswire.TLS10, tlswire.TLS11, tlswire.TLS12}},
	} {
		counter := func() int {
			out, err := exec.Command("docker", "exec", "padlockgo-db-"+name, tc.client, "-uroot", "-ppadlockgo", "-N", "-e",
				"select coalesce(sum(sum_connect_errors), 0) from performance_schema.host_cache").Output()
			n, bad := strconv.Atoi(strings.TrimSpace(string(out)))
			if err != nil || bad != nil {
				t.Fatalf("%s: %q %v", name, out, err)
			}
			return n
		}
		before := counter()
		p := New(5*time.Second, "padlockgo-test")
		p.Lookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		e := p.Endpoint(context.Background(), mysql(tc.port))
		if e.Status != facts.StatusOK || len(serious(e)) > 0 {
			t.Fatalf("%s: %s %q %+v", name, e.Status, e.Reason, e.Gaps)
		}
		e.TLS.Versions[tlswire.SSL20] = facts.No // not asked
		versions(t, e, tc.want...)
		time.Sleep(500 * time.Millisecond)
		if got := counter() - before; got != e.Connections || got > tc.most {
			t.Errorf("%s counted %d connections, reported are %d, the limit is %d", name, got, e.Connections, tc.most)
		}
		t.Logf("%s: %d connections", name, e.Connections)
	}
}
