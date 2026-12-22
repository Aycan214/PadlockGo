package analyze

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/Aycan214/certgate/internal/discover"
	"github.com/Aycan214/certgate/internal/facts"
	"github.com/Aycan214/certgate/internal/starttls"
)

// Schemes are the protocols a target may name.
var Schemes = []string{"https", "tls", "smtp", "submission", "imap", "pop3", "ftp", "postgres"}

// ParseTarget reads what the user typed: example.com, a URL, host:port or
// smtp://mail.example.com. domain is set when it is a registered domain
// without anything else, so that its hosts can be looked up.
func ParseTarget(raw string) (t facts.Target, domain bool, err error) {
	s := strings.TrimSpace(raw)
	bad := func(why string) (facts.Target, bool, error) {
		return facts.Target{}, false, fmt.Errorf("%q is not a host name: %s", raw, why)
	}
	if s == "" {
		return facts.Target{}, false, errors.New("the host name is empty")
	}
	t = facts.Target{Scheme: "https", Origin: facts.Given}
	bare := true
	hostport := s
	if scheme, _, ok := strings.Cut(s, "://"); ok {
		bare = false
		u, err := url.Parse(s)
		if err != nil {
			return bad("the address can't be read")
		}
		t.Scheme = strings.ToLower(scheme)
		if t.Scheme == "http" {
			t.Scheme = "https" // HTTP is always checked along with it
		}
		if t.Scheme == "postgresql" {
			t.Scheme = "postgres"
		}
		if !slices.Contains(Schemes, t.Scheme) {
			return bad(fmt.Sprintf("the protocol %s is not supported (use %s)", t.Scheme, strings.Join(Schemes, ", ")))
		}
		hostport = u.Host // drops a user name and password
	} else {
		hostport, _, _ = strings.Cut(hostport, "/")
	}
	host, port := hostport, ""
	if ip, err := netip.ParseAddr(strings.Trim(hostport, "[]")); err == nil {
		host = ip.String()
	} else if h, p, err := net.SplitHostPort(hostport); err == nil {
		host, port, bare = h, p, false
	}
	t.Port = starttls.Ports[t.Scheme]
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return bad("the port is not a number between 1 and 65535")
		}
		if t.Port = n; n == 80 && t.Scheme == "https" {
			t.Port = 443 // port 80 is always checked along with it
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		t.Host = ip.String()
		return t, false, nil
	}
	if strings.HasPrefix(host, "-") {
		return bad("a host name can't begin with a hyphen (is this a mistyped option? see certgate -h)")
	}
	if strings.HasPrefix(host, "*.") {
		return bad("give a real host instead of a wildcard")
	}
	if !strings.Contains(host, ".") { // localhost, or a name on the local network
		if host = strings.ToLower(host); host == "" || strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return bad("it contains characters that no host name has")
		}
		t.Host = host
		return t, false, nil
	}
	ascii, ok := discover.Host(host)
	if !ok {
		return bad("it contains characters that no host name has")
	}
	t.Host = ascii
	registered, err := publicsuffix.EffectiveTLDPlusOne(ascii)
	return t, bare && err == nil && registered == ascii, nil
}
