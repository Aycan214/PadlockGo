package scanner

import (
	"fmt"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"strings"
)

// Severity ranks how urgent a finding is. Higher values are more severe.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

// AllSeverities lists severities from most to least severe.
var AllSeverities = []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}

// String returns the lowercase severity name ("high").
func (s Severity) String() string {
	if s < SeverityInfo || s > SeverityCritical {
		return "unknown"
	}
	return severityNames[s]
}

// Label returns the uppercase severity name ("HIGH") for display.
func (s Severity) Label() string {
	return i18n.T(strings.ToUpper(s.String()))
}

// ParseSeverity converts a name such as "high" into a Severity.
func ParseSeverity(raw string) (Severity, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	for i, name := range severityNames {
		if v == name {
			return Severity(i), nil
		}
	}
	return SeverityInfo, fmt.Errorf("unknown severity %q (expected one of: %s)", raw, strings.Join(severityNames[:], ", "))
}

// MarshalText encodes the severity as its name in JSON and other text formats.
func (s Severity) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// UnmarshalText decodes a severity name.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// SARIFLevel maps the severity onto the SARIF result levels.
func (s Severity) SARIFLevel() string {
	switch s {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// SecurityScore returns a CVSS-like score that GitHub code scanning uses to
// bucket SARIF results (>=9 critical, >=7 high, >=4 medium, >0 low).
func (s Severity) SecurityScore() string {
	switch s {
	case SeverityCritical:
		return "9.5"
	case SeverityHigh:
		return "7.5"
	case SeverityMedium:
		return "5.0"
	case SeverityLow:
		return "3.0"
	default:
		return "0.0"
	}
}
