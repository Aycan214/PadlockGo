package reporter

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Aycan214/padlockgo/internal/scanner"
)

// DefaultOutputDir is where reports go when --output-file is not set.
const DefaultOutputDir = "padlockgo-reports"

var supportedFormats = []string{"json", "sarif", "markdown", "junit", "html", "gitlab", "github"}

// ParseFormats parses a comma-separated --output-format value.
func ParseFormats(raw string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		f := strings.ToLower(strings.TrimSpace(part))
		if f == "" {
			continue
		}
		if f == "md" {
			f = "markdown"
		}
		valid := false
		for _, s := range supportedFormats {
			if f == s {
				valid = true
			}
		}
		if !valid {
			return nil, fmt.Errorf("unsupported output format %q (supported: %s)", f, strings.Join(supportedFormats, ", "))
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out, nil
}

// DefaultFilename returns the file name used for format inside the output dir.
func DefaultFilename(format string) string {
	switch format {
	case "json":
		return "padlockgo-report.json"
	case "sarif":
		return "padlockgo-report.sarif"
	case "markdown":
		return "padlockgo-report.md"
	case "junit":
		return "padlockgo-junit.xml"
	case "gitlab":
		return "padlockgo-codequality.json"
	default:
		return "padlockgo-report.html"
	}
}

// Render produces the bytes for one format.
func Render(format string, rep *scanner.Report, gates scanner.Gates) ([]byte, error) {
	switch format {
	case "json":
		return RenderJSON(rep, gates)
	case "sarif":
		return RenderSARIF(rep)
	case "markdown":
		return []byte(RenderMarkdown(rep, gates)), nil
	case "junit":
		return RenderJUnit(rep, gates)
	case "html":
		return RenderHTML(rep, gates)
	case "gitlab":
		return RenderGitLab(rep)
	case "github":
		return RenderGitHub(rep), nil
	default:
		return nil, fmt.Errorf("unsupported output format %q", format)
	}
}

// ExportReports writes each format to outputFile (single format, "-" for
// stdout) or to outputDir/<default name>. It returns the paths written.
func ExportReports(rep *scanner.Report, gates scanner.Gates, formats []string, outputFile, outputDir string, stdout io.Writer) ([]string, error) {
	if len(formats) == 0 {
		return nil, nil
	}
	outputFile = strings.TrimSpace(outputFile)
	if outputFile != "" && len(formats) > 1 {
		return nil, fmt.Errorf("--output-file can only be used with a single --output-format (got %d); use --output-dir for several", len(formats))
	}
	dir := strings.TrimSpace(outputDir)
	if dir == "" {
		dir = DefaultOutputDir
	}

	var written []string
	for _, format := range formats {
		payload, err := Render(format, rep, gates)
		if err != nil {
			return written, fmt.Errorf("render %s report: %w", format, err)
		}
		// GitHub reads its commands from the output, so a file is no use.
		if outputFile == "-" || format == "github" && outputFile == "" {
			if _, err := stdout.Write(payload); err != nil {
				return written, fmt.Errorf("write %s report to stdout: %w", format, err)
			}
			written = append(written, "stdout")
			continue
		}
		dest := outputFile
		if dest == "" {
			dest = filepath.Join(dir, DefaultFilename(format))
		}
		if err := WriteFile(dest, payload); err != nil {
			return written, err
		}
		written = append(written, dest)
	}
	return written, nil
}

// WriteFile writes data to path, creating parent directories.
func WriteFile(path string, data []byte) error {
	if parent := filepath.Dir(path); parent != "" && parent != "." {
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return fmt.Errorf("create directory %q: %w", parent, err)
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write %q: %w", path, err)
	}
	return nil
}

// AppendGitHubStepSummary appends the Markdown report to $GITHUB_STEP_SUMMARY.
func AppendGitHubStepSummary(rep *scanner.Report, gates scanner.Gates, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open GitHub step summary %q: %w", path, err)
	}
	defer f.Close()
	if _, err := io.WriteString(f, RenderMarkdown(rep, gates)+"\n"); err != nil {
		return fmt.Errorf("write GitHub step summary %q: %w", path, err)
	}
	return nil
}
