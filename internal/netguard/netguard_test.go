package netguard

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestPublic(t *testing.T) {
	for ip, want := range map[string]bool{
		"1.1.1.1": true, "8.8.8.8": true, "2606:4700::1111": true,
		"127.0.0.1": false, "10.0.0.1": false, "192.168.1.1": false, "172.16.0.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "0.0.0.0": false, "::1": false, "fe80::1": false, "fd00::1": false, "::ffff:127.0.0.1": false,
		"::ffff:10.0.0.1": false, "224.0.0.1": false, "255.255.255.255": false, "2001:db8::1": false, "64:ff9b::7f00:1": false,
		"2002:7f00:1::": false,
	} {
		if got := Public(netip.MustParseAddr(ip)); got != want {
			t.Errorf("Public(%s) = %v", ip, got)
		}
	}
}

func TestFetcherStaysOutside(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	f := NewFetcher(2*time.Second, "test")
	if _, _, err := f.Get(context.Background(), srv.URL, 1<<10); !errors.Is(err, ErrPrivate) || hit {
		t.Errorf("err = %v, server reached: %v", err, hit)
	}
	for _, u := range []string{"file:///etc/passwd", "ldap://example.com/x", "gopher://example.com"} {
		if _, _, err := f.Get(context.Background(), u, 10); err == nil {
			t.Errorf("%s was fetched", u)
		}
	}
}
