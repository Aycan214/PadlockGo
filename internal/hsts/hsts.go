// Package hsts reads the Strict-Transport-Security header like a browser
// does (RFC 6797).
package hsts

import (
	"errors"
	"strconv"
	"strings"

	"github.com/Aycan214/padlockgo/internal/i18n"
)

// Policy is a valid header.
type Policy struct {
	MaxAge            int64 // seconds
	IncludeSubDomains bool
	Preload           bool
}

// Days is MaxAge in whole days.
func (p Policy) Days() int64 { return p.MaxAge / 86400 }

// Parse reads one header value. An error means that browsers ignore it.
func Parse(header string) (Policy, error) {
	var p Policy
	seen := map[string]bool{}
	age := false
	for part := range strings.SplitSeq(header, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue // empty directives are allowed
		}
		name, value, hasValue := strings.Cut(part, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		if !token(name) {
			return p, errors.New(i18n.Tf("%q is not a directive", part))
		}
		if seen[name] {
			return p, errors.New(i18n.Tf("%s appears twice", name))
		}
		seen[name] = true
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		switch name {
		case "max-age":
			n, err := strconv.ParseInt(value, 10, 64)
			if !digits(value) {
				return p, errors.New(i18n.Tf("max-age=%q is not a number", value))
			}
			if err != nil {
				n = 1<<63 - 1 // larger than any clock: as good as forever
			}
			p.MaxAge, age = n, true
		case "includesubdomains":
			if hasValue {
				return p, errors.New(i18n.T("includeSubDomains takes no value"))
			}
			p.IncludeSubDomains = true
		case "preload":
			p.Preload = !hasValue
		}
	}
	if !age {
		return p, errors.New(i18n.T("max-age is missing"))
	}
	return p, nil
}

func digits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

func token(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r >= 0x7f || strings.ContainsRune(`()<>@,:\"/[]?={}`, r) {
			return false
		}
	}
	return true
}
