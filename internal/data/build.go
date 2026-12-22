package data

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Get downloads one of the Files.
type Get func(ctx context.Context, name, url string) ([]byte, error)

const ccadb = "https://ccadb.my.salesforce-sites.com/ccadb/"

// File is a public source of the bundle.
type File struct{ Name, URL string }

// Files are the sources, all published by the browser vendors.
var Files = []File{
	{"chrome.csv", ccadb + "Report?Name=ChromeTLSServerAuthenticationCSV"},
	{"mozilla.csv", ccadb + "Report?Name=MozillaTLSServerAuthenticationCSV"},
	{"apple.csv", ccadb + "Report?Name=AppleTLSServerAuthenticationCSV"},
	{"ms.csv", ccadb + "Report?Name=MicrosoftTLSServerAuthenticationCSV"},
	{"caa.csv", ccadb + "AllCAAIdentifiersReportCSVV2"},
	{"loglist_chrome.json", "https://www.gstatic.com/ct/log_list/v3/log_list.json"},
	{"loglist_apple.json", "https://valid.apple.com/ct/log_list/current_log_list.json"},
}

// Build downloads the sources and puts a bundle together. It fails as a whole
// if any part is missing or looks incomplete.
func Build(ctx context.Context, get Get, now time.Time) (*Bundle, error) {
	raw := make([][]byte, len(Files))
	errs := make([]error, len(Files))
	done := make(chan int)
	for i, f := range Files {
		go func() {
			raw[i], errs[i] = get(ctx, f.Name, f.URL)
			done <- i
		}()
	}
	for range Files {
		<-done
	}
	for i, err := range errs {
		if err != nil {
			return nil, fmt.Errorf("%s: %w", Files[i].URL, err)
		}
	}
	b := &Bundle{Format: format, BuiltAt: now.UTC().Truncate(time.Second), CAA: map[string][]string{}}
	for _, f := range Files {
		b.Sources = append(b.Sources, f.URL)
	}
	for i, s := range []Store{Chrome, Mozilla, Apple, Microsoft} {
		if err := b.addRoots(s, raw[i]); err != nil {
			return nil, fmt.Errorf("%s roots: %w", s.Label(), err)
		}
	}
	if err := b.addCAA(raw[4]); err != nil {
		return nil, fmt.Errorf("CAA names: %w", err)
	}
	if err := b.addLogs(raw[5], false); err != nil {
		return nil, fmt.Errorf("CT logs of Chrome: %w", err)
	}
	if err := b.addLogs(raw[6], true); err != nil {
		return nil, fmt.Errorf("CT logs of Apple: %w", err)
	}
	slices.SortFunc(b.Roots, func(x, y Root) int { return strings.Compare(x.Name, y.Name) })
	return b, b.check()
}

// table reads a CSV with a header line.
func table(raw []byte) ([]map[string]string, error) {
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	all, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(all) < 2 {
		return nil, errors.New("the file is empty")
	}
	var out []map[string]string
	for _, line := range all[1:] {
		row := map[string]string{}
		for i, name := range all[0] {
			if i < len(line) {
				row[name] = strings.TrimSpace(line[i])
			}
		}
		out = append(out, row)
	}
	return out, nil
}

func (b *Bundle) addRoots(s Store, raw []byte) error {
	rows, err := table(raw)
	if err != nil {
		return err
	}
	for _, row := range rows {
		block, _ := pem.Decode([]byte(strings.Trim(row["X.509 Certificate (PEM)"], "' \n")))
		if block == nil {
			return fmt.Errorf("%s has no certificate", row["Certificate Name"])
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("%s: %w", row["Certificate Name"], err)
		}
		if want := row["SHA-256 Fingerprint"]; want != "" && !strings.EqualFold(want, fmt.Sprintf("%x", sha256.Sum256(cert.Raw))) {
			return fmt.Errorf("%s: the fingerprint does not match", row["Certificate Name"])
		}
		e, ok, err := entry(s, row)
		if err != nil {
			return fmt.Errorf("%s: %w", row["Certificate Name"], err)
		}
		if !ok {
			continue
		}
		i := slices.IndexFunc(b.Roots, func(r Root) bool { return bytes.Equal(r.DER, cert.Raw) })
		if i < 0 {
			b.Roots = append(b.Roots, Root{DER: cert.Raw, Name: row["Certificate Name"], Stores: map[Store]Entry{}, Cert: cert})
			i = len(b.Roots) - 1
		}
		b.Roots[i].Stores[s] = e
	}
	return nil
}

// entry reads the restrictions of one root. ok is false when the store
// doesn't use it for websites any more.
func entry(s Store, row map[string]string) (e Entry, ok bool, err error) {
	switch s {
	case Chrome:
		if v := row["sct_not_after_sec"]; v != "" {
			sec, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return e, false, err
			}
			e.IssuedUntil = time.Unix(sec, 0).UTC()
		}
		e.Names = names(row["permitted_dns_names"])
	case Mozilla:
		if e.IssuedUntil, err = day(row["Distrust for TLS After Date"]); err != nil {
			return e, false, err
		}
		e.Names = names(row["Mozilla Applied Constraints"])
	case Microsoft:
		if row["Microsoft Disabled Date"] != "" || strings.Contains(row["Microsoft Disallow EKU List"], "Server Authentication") {
			return e, false, nil
		}
		if strings.Contains(row["Microsoft Not Before EKU List"], "Server Authentication") {
			if e.IssuedUntil, err = day(row["Microsoft Not Before Date"]); err != nil {
				return e, false, err
			}
		}
		e.Names = names(row["Microsoft TLD Restriction"])
	}
	return e, true, nil
}

// day is the end of a date like 8/6/2026: the reports give no hour, and the
// later reading never calls a good certificate bad.
func day(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse("1/2/2006", v)
	if err != nil {
		return time.Time{}, err
	}
	return t.Add(24*time.Hour - time.Second), nil
}

func names(v string) []string {
	var out []string
	for _, n := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' }) {
		if n = strings.ToLower(strings.Trim(n, "\"'")); strings.Contains(n, ".") {
			out = append(out, n)
		}
	}
	return out
}

func (b *Bundle) addCAA(raw []byte) error {
	rows, err := table(raw)
	if err != nil {
		return err
	}
	for _, row := range rows {
		id := strings.ToUpper(strings.ReplaceAll(row["Subject Key Identifier (Hex)"], ":", ""))
		if id == "" {
			continue
		}
		for _, d := range names(row["Recognized CAA Domains"]) {
			if !slices.Contains(b.CAA[id], d) {
				b.CAA[id] = append(b.CAA[id], d)
			}
		}
	}
	return nil
}

func (b *Bundle) addLogs(raw []byte, apple bool) error {
	type entry struct {
		Description string `json:"description"`
		ID          string `json:"log_id"`
		Key         string `json:"key"`
		State       map[string]struct {
			Timestamp time.Time `json:"timestamp"`
		} `json:"state"`
	}
	var list struct {
		Timestamp time.Time `json:"log_list_timestamp"`
		Operators []struct {
			Name  string  `json:"name"`
			Logs  []entry `json:"logs"`
			Tiled []entry `json:"tiled_logs"`
		} `json:"operators"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	if !apple {
		if list.Timestamp.IsZero() {
			return errors.New("the list has no date")
		}
		b.LogListAt = list.Timestamp
	}
	add := func(op string, e entry, tiled bool) error {
		id, err := base64.StdEncoding.DecodeString(e.ID)
		if err != nil || len(id) != 32 {
			return fmt.Errorf("log %q has a bad ID", e.Description)
		}
		key, err := base64.StdEncoding.DecodeString(e.Key)
		if err != nil {
			return fmt.Errorf("log %q has a bad key", e.Description)
		}
		var st LogState
		for name, s := range e.State {
			st = LogState{State: name, Since: s.Timestamp}
		}
		i := slices.IndexFunc(b.Logs, func(l Log) bool { return bytes.Equal(l.ID, id) })
		if i < 0 {
			b.Logs = append(b.Logs, Log{ID: id, Key: key, Name: e.Description, Operator: op, Tiled: tiled})
			i = len(b.Logs) - 1
		}
		if apple {
			b.Logs[i].Apple = st
		} else {
			b.Logs[i].Chrome = st
		}
		return nil
	}
	for _, op := range list.Operators {
		for _, e := range op.Logs {
			if err := add(op.Name, e, false); err != nil {
				return err
			}
		}
		for _, e := range op.Tiled {
			if err := add(op.Name, e, true); err != nil {
				return err
			}
		}
	}
	return nil
}
