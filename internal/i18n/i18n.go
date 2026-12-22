// Package i18n translates PadlockGo's reports. English is the source language:
// every text is written in English in the code, and a catalog maps it to
// another language. A text without a translation stays English.
//
// The language is process-wide (SetLang), set once from --lang before a scan.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"time"
)

//go:embed tr
var files embed.FS

// Languages lists the output languages, English first.
var Languages = []string{"en", "tr"}

// RuleText is a rule's translated title, description and fix.
type RuleText struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Remediation string `json:"remediation"`
}

type catalog struct {
	Rules map[string]RuleText `json:"rules"`
	UI    map[string]string   `json:"ui"`
}

var (
	current  = "en"
	loadOnce sync.Once
	loaded   map[string]*catalog
	loadErr  error
)

// SetLang selects the output language ("en" or "tr").
func SetLang(lang string) error {
	l := strings.ToLower(strings.TrimSpace(lang))
	if l == "" {
		l = "en"
	}
	for _, known := range Languages {
		if l == known {
			current = l
			return nil
		}
	}
	return fmt.Errorf("unknown language %q (use %s)", lang, strings.Join(Languages, " or "))
}

// Lang returns the output language.
func Lang() string { return current }

func cat() *catalog {
	if current == "en" {
		return nil
	}
	loadOnce.Do(func() { loaded, loadErr = load() })
	if loadErr != nil {
		return nil
	}
	return loaded[current]
}

// load merges every JSON file under a language folder: tr/rules.json and
// tr/ui.json.
func load() (map[string]*catalog, error) {
	out := map[string]*catalog{}
	for _, lang := range Languages[1:] {
		c := &catalog{Rules: map[string]RuleText{}, UI: map[string]string{}}
		paths, err := fs.Glob(files, lang+"/*.json")
		if err != nil {
			return nil, err
		}
		for _, p := range paths {
			data, err := files.ReadFile(p)
			if err != nil {
				return nil, err
			}
			var part catalog
			if err := json.Unmarshal(data, &part); err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			for k, v := range part.Rules {
				c.Rules[k] = v
			}
			for k, v := range part.UI {
				c.UI[k] = v
			}
		}
		out[lang] = c
	}
	return out, nil
}

// LoadError reports a broken catalog (for tests).
func LoadError() error {
	loadOnce.Do(func() { loaded, loadErr = load() })
	return loadErr
}

// T translates a UI text (or a fmt format, before Sprintf).
func T(s string) string {
	if c := cat(); c != nil {
		if v, ok := c.UI[s]; ok && v != "" {
			return v
		}
	}
	return s
}

// N marks a text that is translated later, when it is shown: a constant or a
// package variable, which exist before the language is known.
func N(s string) string { return s }

// Tf is fmt.Sprintf with a translated format.
func Tf(format string, args ...any) string { return fmt.Sprintf(T(format), args...) }

// Date writes a day for people: "15 Mar 2027", in Turkish "15 Mart 2027".
func Date(t time.Time) string {
	t = t.UTC()
	if current == "tr" {
		months := [...]string{"Ocak", "Şubat", "Mart", "Nisan", "Mayıs", "Haziran", "Temmuz", "Ağustos", "Eylül", "Ekim", "Kasım", "Aralık"}
		return fmt.Sprintf("%d %s %d", t.Day(), months[t.Month()-1], t.Year())
	}
	return t.Format("2 Jan 2006")
}

// Rule returns a rule's translation.
func Rule(id string) (RuleText, bool) {
	if c := cat(); c != nil {
		r, ok := c.Rules[id]
		return r, ok
	}
	return RuleText{}, false
}

// Catalog returns the raw catalog of a language, for completeness tests.
func Catalog(lang string) (rules map[string]RuleText, ui map[string]string) {
	if err := LoadError(); err != nil {
		return nil, nil
	}
	c := loaded[lang]
	if c == nil {
		return nil, nil
	}
	return c.Rules, c.UI
}
