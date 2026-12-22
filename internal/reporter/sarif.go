package reporter

import (
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/version"
)

// SARIF 2.1.0 subset: enough for GitHub code scanning.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifText      `json:"help"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// sarifRegion places a code finding on its line, so GitHub code scanning
// annotates the pull request at that line.
type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// place is where the user wrote the server down. A finding is about a server
// and not about a file, but code scanning only shows findings in files.
func place(f scanner.Finding) (file string, line int) {
	if f.File != "" {
		return f.File, max(1, f.Line)
	}
	if !strings.Contains(f.URL, "://") {
		return filepath.ToSlash(f.URL), 1 // a certificate file
	}
	return ".padlockgo.yml", 1
}

func sarifLocationOf(f scanner.Finding) sarifLocation {
	file, line := place(f)
	loc := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: (&url.URL{Path: file}).String(), URIBaseID: "%SRCROOT%"}, Region: &sarifRegion{StartLine: line}}}
	if filepath.IsAbs(file) {
		loc.PhysicalLocation.ArtifactLocation = sarifArtifact{URI: (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(file), "/")}).String()}
	}
	return loc
}

type sarifInvocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	StartTimeUTC        string `json:"startTimeUtc"`
	EndTimeUTC          string `json:"endTimeUtc"`
}

// RenderSARIF serializes the report as SARIF 2.1.0.
func RenderSARIF(rep *scanner.Report) ([]byte, error) {
	ruleIndex := make(map[string]int)
	rules := make([]sarifRule, 0, len(rep.Rules))
	for _, r := range rep.Rules {
		if _, dup := ruleIndex[r.ID]; dup {
			continue
		}
		ruleIndex[r.ID] = len(rules)
		helpURI := ""
		if len(r.References) > 0 {
			helpURI = r.References[0]
		}
		props := map[string]any{"tags": []string{"security", string(r.Category)}, "category": string(r.Category), "security-severity": r.Severity.SecurityScore()}
		rules = append(rules, sarifRule{
			ID:                   r.ID,
			Name:                 ruleName(r.ID),
			ShortDescription:     sarifText{Text: r.Title},
			FullDescription:      sarifText{Text: r.Description},
			Help:                 sarifText{Text: r.Remediation, Markdown: "**Fix:** " + r.Remediation},
			HelpURI:              helpURI,
			DefaultConfiguration: sarifConfig{Level: r.Severity.SARIFLevel()},
			Properties:           props,
		})
	}

	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		idx, ok := ruleIndex[f.RuleID]
		if !ok {
			continue
		}
		msg := shortURL(f.URL) + ": " + f.Title
		if f.Subject != "" {
			msg += " (" + f.Subject + ")"
		}
		if f.Evidence != "" {
			msg += ". Evidence: " + f.Evidence
		}
		props := map[string]any{"severity": f.Severity.String(), "category": string(f.Category), "new": f.New, "confidence": string(f.Confidence), "url": f.URL, "security-severity": f.Severity.SecurityScore()}
		level := f.Severity.SARIFLevel()
		if f.NeedsReview() {
			// Unverified: a note, so code scanning doesn't block on it.
			level = "note"
			msg += ". " + i18n.T(reviewNote)
			props["security-severity"] = "0.0"
		}
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: idx,
			Level:     level,
			Message:   sarifText{Text: msg},
			Locations: []sarifLocation{sarifLocationOf(f)},
			PartialFingerprints: map[string]string{
				"padlockgo/v1": f.Fingerprint,
			},
			Properties: props,
		})
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "PadlockGo",
				Version:        version.String(),
				InformationURI: "https://github.com/Aycan214/padlockgo",
				Rules:          rules,
			}},
			Results: results,
			Invocations: []sarifInvocation{{
				ExecutionSuccessful: !rep.Interrupted && len(rep.Gaps()) == 0,
				StartTimeUTC:        rep.StartedAt.UTC().Format(time.RFC3339),
				EndTimeUTC:          rep.FinishedAt.UTC().Format(time.RFC3339),
			}},
		}},
	}
	return encodeJSON(doc)
}

// ruleName turns "cert.name-mismatch" into "CertNameMismatch".
func ruleName(id string) string {
	var b strings.Builder
	for _, part := range strings.FieldsFunc(id, func(r rune) bool { return r == '.' || r == '-' || r == '_' }) {
		b.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return b.String()
}
