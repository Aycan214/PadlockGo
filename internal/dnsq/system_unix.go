//go:build !windows

package dnsq

import "os"

// system returns the DNS servers of this machine.
func system() []string {
	b, _ := os.ReadFile("/etc/resolv.conf")
	return nameservers(string(b))
}
