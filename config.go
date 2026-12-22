package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Aycan214/padlockgo/internal/scanner"
)

// defaultConfigFiles are read from the working directory when --config is not
// given.
var defaultConfigFiles = []string{".padlockgo.yml", ".padlockgo.yaml"}

// fileConfig is the content of .padlockgo.yml. Flags given on the command line
// win over the file.
type fileConfig struct {
	path   string
	values map[string]string   // scalar settings by key
	lists  map[string][]string // targets, only, skip
	ignore []scanner.Suppression
	// targetLines are the lines the targets stand on, so that a finding can
	// point at one.
	targetLines []int
}

var (
	configScalars = map[string]bool{"fail-on": true, "min-severity": true, "min-days": true, "lang": true, "ca-file": true, "policy": true, "timeout": true, "host-timeout": true, "concurrency": true, "max-hosts": true, "hosts-file": true, "no-discover": true, "discover": true, "strict-hosts": true, "offline": true, "resolver": true}
	configLists   = map[string]bool{"targets": true, "only": true, "skip": true}
	ignoreKeys    = map[string]bool{"rule": true, "url": true, "reason": true, "until": true}
)

// loadConfig reads the config file. explicit is the --config value; without
// it, a missing default file is not an error.
func loadConfig(explicit string) (*fileConfig, error) {
	paths := defaultConfigFiles
	if explicit != "" {
		paths = []string{explicit}
	}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && explicit == "" {
				continue
			}
			return nil, fmt.Errorf("config: %w", err)
		}
		cfg, err := parseConfig(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		cfg.path = p
		return cfg, nil
	}
	return nil, nil
}

// parseConfig reads the small YAML subset PadlockGo's config uses: top-level
// `key: value` pairs, lists of scalars (`[a, b]` or `- a` lines) and the
// `ignore:` list of mappings. Anything else is an error with a line number,
// so a typo never silently disables a setting.
func parseConfig(data []byte) (*fileConfig, error) {
	cfg := &fileConfig{values: map[string]string{}, lists: map[string][]string{}}
	block := ""     // the top-level key whose block we are in
	itemIndent := 0 // indentation of the keys of the current ignore item
	var item map[string]string
	var itemLine int

	flush := func() error {
		if item == nil {
			return nil
		}
		s, err := suppressionFrom(item)
		if err != nil {
			return fmt.Errorf("line %d: %w", itemLine, err)
		}
		cfg.ignore = append(cfg.ignore, s)
		item = nil
		return nil
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i, raw := range lines {
		n := i + 1
		line := strings.TrimRight(stripComment(raw), " \t")
		if strings.TrimSpace(line) == "" || strings.TrimSpace(line) == "---" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if strings.HasPrefix(strings.TrimLeft(line, " "), "\t") {
			return nil, fmt.Errorf("line %d: use spaces, not tabs, for indentation", n)
		}
		text := strings.TrimSpace(line)

		// A list may stand under its key without indentation.
		if indent == 0 && !(block != "" && (text == "-" || strings.HasPrefix(text, "- "))) {
			if err := flush(); err != nil {
				return nil, err
			}
			key, value, ok := splitKey(text)
			if !ok {
				return nil, fmt.Errorf("line %d: expected `key: value`", n)
			}
			switch {
			case configScalars[key]:
				if value == "" {
					return nil, fmt.Errorf("line %d: %s needs a value", n, key)
				}
				cfg.values[key] = unquote(value)
				block = ""
			case configLists[key]:
				cfg.lists[key] = nil
				if value != "" {
					list, err := inlineList(value)
					if err != nil {
						return nil, fmt.Errorf("line %d: %w", n, err)
					}
					cfg.lists[key] = list
					if key == "targets" {
						for range list {
							cfg.targetLines = append(cfg.targetLines, n)
						}
					}
					block = ""
				} else {
					block = key
				}
			case key == "ignore":
				if value != "" && value != "[]" {
					return nil, fmt.Errorf("line %d: ignore takes a list of entries (- rule: …)", n)
				}
				block = key
			default:
				return nil, fmt.Errorf("line %d: unknown setting %q", n, key)
			}
			continue
		}

		switch {
		case configLists[block]:
			if !strings.HasPrefix(text, "- ") && text != "-" {
				return nil, fmt.Errorf("line %d: expected a list item (- value) under %s", n, block)
			}
			cfg.lists[block] = append(cfg.lists[block], unquote(strings.TrimSpace(strings.TrimPrefix(text, "-"))))
			if block == "targets" {
				cfg.targetLines = append(cfg.targetLines, n)
			}
		case block == "ignore":
			if strings.HasPrefix(text, "- ") || text == "-" {
				if err := flush(); err != nil {
					return nil, err
				}
				item, itemLine = map[string]string{}, n
				rest := strings.TrimSpace(strings.TrimPrefix(text, "-"))
				// Following keys line up with the first key: "- rule: x" at
				// indent 2 puts "reason:" at indent 4.
				itemIndent = indent + len(text) - len(strings.TrimLeft(text[1:], " "))
				if rest == "" {
					itemIndent = -1 // keys follow on the next lines
					continue
				}
				if err := setItemKey(item, rest, n); err != nil {
					return nil, err
				}
				continue
			}
			if item == nil {
				return nil, fmt.Errorf("line %d: expected an ignore entry starting with -", n)
			}
			if itemIndent == -1 {
				itemIndent = indent
			}
			if indent != itemIndent {
				return nil, fmt.Errorf("line %d: inconsistent indentation in ignore entry", n)
			}
			if err := setItemKey(item, text, n); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("line %d: unexpected indentation", n)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func setItemKey(item map[string]string, text string, n int) error {
	key, value, ok := splitKey(text)
	if !ok {
		return fmt.Errorf("line %d: expected `key: value`", n)
	}
	if !ignoreKeys[key] {
		return fmt.Errorf("line %d: unknown ignore field %q (use rule, url, reason, until)", n, key)
	}
	item[key] = unquote(value)
	return nil
}

func suppressionFrom(item map[string]string) (scanner.Suppression, error) {
	s := scanner.Suppression{Rule: item["rule"], URL: item["url"], Reason: item["reason"]}
	if s.Rule == "" {
		return s, errors.New("an ignore entry needs a rule")
	}
	if strings.TrimSpace(s.Reason) == "" {
		return s, fmt.Errorf("ignore entry for %s needs a reason (why is this accepted?)", s.Rule)
	}
	if u := item["until"]; u != "" {
		d, err := time.Parse("2006-01-02", u)
		if err != nil {
			return s, fmt.Errorf("until must be a date like 2027-03-31, got %q", u)
		}
		s.Until = d.Add(24*time.Hour - time.Nanosecond) // valid through that day
	}
	return s, nil
}

func splitKey(text string) (key, value string, ok bool) {
	k, v, found := strings.Cut(text, ":")
	k = strings.TrimSpace(k)
	if !found || k == "" || strings.ContainsAny(k, " \"'") {
		return "", "", false
	}
	return k, strings.TrimSpace(v), true
}

// stripComment removes a # comment that is not inside quotes.
func stripComment(line string) string {
	var quote rune
	for i, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
		case r == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return line[:i]
		}
	}
	return line
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		if s, err := strconv.Unquote(v); err == nil {
			return s
		}
	}
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return strings.ReplaceAll(v[1:len(v)-1], "''", "'")
	}
	return v
}

func inlineList(v string) ([]string, error) {
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return []string{unquote(v)}, nil
	}
	var out []string
	for _, part := range strings.Split(strings.TrimSuffix(strings.TrimPrefix(v, "["), "]"), ",") {
		if p := unquote(part); p != "" {
			out = append(out, p)
		}
	}
	return out, nil
}

// applyConfig copies config values into the flags of the same name that the
// user did not set.
func applyConfig(fs *flag.FlagSet, cfg *fileConfig) error {
	if cfg == nil {
		return nil
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	apply := func(key, value string) error {
		if key == "targets" || set[key] {
			return nil // read by the caller, or the command line wins
		}
		if err := fs.Set(key, value); err != nil {
			return fmt.Errorf("%s: %s: %v", cfg.path, key, err)
		}
		return nil
	}
	for key, value := range cfg.values {
		if err := apply(key, value); err != nil {
			return err
		}
	}
	for key, list := range cfg.lists {
		if err := apply(key, strings.Join(list, ",")); err != nil {
			return err
		}
	}
	return nil
}
