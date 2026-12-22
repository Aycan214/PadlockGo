package hsts

import "testing"

// The examples of RFC 6797, section 6.2, and what real servers send.
func TestParse(t *testing.T) {
	for header, want := range map[string]Policy{
		"max-age=31536000":                                {MaxAge: 31536000},
		"max-age=15768000 ; includeSubDomains":            {MaxAge: 15768000, IncludeSubDomains: true},
		`max-age="31536000"`:                              {MaxAge: 31536000},
		"max-age=0":                                       {},
		"max-age=0; includeSubDomains":                    {IncludeSubDomains: true},
		"MAX-AGE=5;INCLUDESUBDOMAINS;PRELOAD":             {MaxAge: 5, IncludeSubDomains: true, Preload: true},
		";max-age=5;;":                                    {MaxAge: 5},
		"max-age=5; something=else; other":                {MaxAge: 5},
		"max-age=99999999999999999999":                    {MaxAge: 1<<63 - 1},
		"max-age = 63072000 ; includeSubDomains; preload": {MaxAge: 63072000, IncludeSubDomains: true, Preload: true},
	} {
		if got, err := Parse(header); err != nil || got != want {
			t.Errorf("%q: %+v, %v", header, got, err)
		}
	}
	for _, header := range []string{"", "includeSubDomains", "max-age", "max-age=", "max-age=-1", "max-age=1 day", "max-age=1.5", "max-age=5; max-age=6", "max-age=5, includeSubDomains", "max-age=5; includeSubDomains=true"} {
		if got, err := Parse(header); err == nil {
			t.Errorf("%q was accepted: %+v", header, got)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("max-age=1; includeSubDomains; preload")
	f.Fuzz(func(t *testing.T, s string) {
		if p, err := Parse(s); err == nil && p.MaxAge < 0 {
			t.Errorf("%q: %d", s, p.MaxAge)
		}
	})
}
