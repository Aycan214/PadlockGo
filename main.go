// Command padlockgo checks the certificates, TLS settings and HTTPS of a domain
// and tells, before visitors notice, what breaks and when. In CI it is a gate.
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"

	"github.com/Aycan214/padlockgo/internal/analyze"
	"github.com/Aycan214/padlockgo/internal/certfile"
	"github.com/Aycan214/padlockgo/internal/data"
	"github.com/Aycan214/padlockgo/internal/discover"
	"github.com/Aycan214/padlockgo/internal/facts"
	"github.com/Aycan214/padlockgo/internal/i18n"
	"github.com/Aycan214/padlockgo/internal/netguard"
	"github.com/Aycan214/padlockgo/internal/reporter"
	"github.com/Aycan214/padlockgo/internal/rules"
	"github.com/Aycan214/padlockgo/internal/scanner"
	"github.com/Aycan214/padlockgo/internal/theme"
	"github.com/Aycan214/padlockgo/internal/tui"
	"github.com/Aycan214/padlockgo/internal/version"
)

// Exit codes, the same as vulngo's.
const (
	exitOK          = 0
	exitGateFailed  = 1
	exitError       = 2 // also when not a single server could be checked
	exitInterrupted = 130
)

func main() {
	ownRoots()
	os.Exit(run(os.Args[1:]))
}

// isTerminal uses the console API, which is reliable for a double-clicked
// .exe where file-mode checks are not.
func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// ownRoots lets PadlockGo's own requests (certificate logs, CAA, OCSP) work in
// a minimal container without a certificate store. Servers are always judged by
// the browsers' stores, with or without this.
func ownRoots() {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return
	}
	if p, err := x509.SystemCertPool(); err == nil && !p.Equal(x509.NewCertPool()) {
		return
	}
	if b, err := data.Load(); err == nil {
		x509.SetFallbackRoots(b.Pool(data.Mozilla))
	}
}

func run(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The output language: PADLOCKGO_LANG, overridden by --lang (or the config).
	if err := i18n.SetLang(os.Getenv("PADLOCKGO_LANG")); err != nil {
		return fail("PADLOCKGO_LANG: %v", err)
	}
	if len(args) == 0 && isTerminal(os.Stdin) && isTerminal(os.Stdout) {
		if cfg, err := loadConfig(""); err == nil && cfg == nil {
			offerInstall()
			if err := tui.Run(ctx, checkForTUI); err != nil {
				fail("%v", err)
				// Keep a double-clicked window open long enough to read it.
				fmt.Fprint(os.Stderr, "\nPress Enter to exit...")
				_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
				return exitError
			}
			return exitOK
		}
	}
	if len(args) > 0 {
		if usage, ok := usages[args[0]]; ok {
			if slices.ContainsFunc(args[1:], func(a string) bool { return a == "-h" || a == "-help" || a == "--help" }) {
				fmt.Println(usage)
				return exitOK
			}
			if len(args) > 1 && (args[0] == "update" || args[0] == "install") {
				return fail("%q takes no arguments; got %q", args[0], args[1])
			}
		}
		switch args[0] {
		case "check":
			args = args[1:]
		case "rules":
			return runRules(args[1:])
		case "discover":
			return runDiscover(ctx, args[1:])
		case "update":
			return runUpdate(ctx)
		case "install":
			return runInstall()
		case "version":
			printVersion()
			return exitOK
		case "help":
			args = []string{"-h"}
		}
	}
	return runCheck(ctx, args)
}

// usages is the help of the commands that have no flags.
var usages = map[string]string{
	"rules":    "Usage: padlockgo rules [ID]\n\nLists the rules, or explains one: padlockgo rules cert.expired",
	"discover": "Usage: padlockgo discover example.com > hosts.txt\n\nPrints the hosts of a domain, one per line, for --hosts-file. It asks the public\ncertificate logs and connects to none of the hosts.",
	"update":   "Usage: padlockgo update\n\nDownloads today's root stores of the browsers, the CT logs and the CAA names. Every\nrelease contains them; this command is for the time in between.",
	"install":  "Usage: padlockgo install\n\nCopies PadlockGo to a folder of your user and adds that folder to your PATH.",
}

func checkForTUI(ctx context.Context, target string, progress func(analyze.Step)) (*scanner.Report, error) {
	opts := analyze.Options{Name: target, Progress: progress}
	if err := addTarget(&opts, target, "", false, true, false); err != nil {
		return nil, err
	}
	rep, err := analyze.Run(ctx, opts)
	if err == nil {
		reporter.Localize(rep)
	}
	return rep, err
}

// addTarget adds what the user named: a certificate file, a domain or a
// server. force looks the hosts below any name up, auto only for a registered
// domain.
func addTarget(opts *analyze.Options, raw, key string, force, auto, listed bool) error {
	raw = strings.TrimSpace(raw)
	if !listed && isCertFile(raw) {
		f, err := certfile.Load(raw, key)
		if err != nil {
			return err
		}
		opts.Files = append(opts.Files, f)
		return nil
	}
	t, domain, err := analyze.ParseTarget(raw)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(opts.Targets, func(o facts.Target) bool { return o.URL() == t.URL() }) {
		opts.Targets = append(opts.Targets, t)
	}
	if (force && strings.Contains(t.Host, ".") || auto && domain) && t.HTTP() && !slices.Contains(opts.Domains, t.Host) {
		opts.Domains = append(opts.Domains, t.Host)
	}
	return nil
}

// isCertFile tells a file from a host: it exists, or its ending is one that
// certificates have and no domain does.
func isCertFile(raw string) bool {
	switch strings.ToLower(filepath.Ext(raw)) {
	case ".pem", ".crt", ".cer", ".der", ".cert":
		return true
	}
	st, err := os.Stat(raw)
	return err == nil && !st.IsDir() && strings.ContainsAny(raw, `/\`)
}

func runCheck(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("padlockgo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	noDiscover := fs.Bool("no-discover", false, "Check only the named hosts; don't look up others in the public certificate logs")
	forceDiscover := fs.Bool("discover", false, "Look up hosts below any given name, not only below a registered domain")
	hostsFile := fs.String("hosts-file", "", "File with one host per line to check as well (make one with padlockgo discover)")
	maxHosts := fs.Int("max-hosts", 100, "Check at most this many hosts; more make the result incomplete")
	strictHosts := fs.Bool("strict-hosts", false, "Hosts that were only found in the logs count as missing too when they don't answer")
	caFile := fs.String("ca-file", "", "Certificates of your own CA (PEM), for internal servers")
	keyFile := fs.String("key", "", "Private key that belongs to the certificate file; only compared, never shown")
	at := fs.String("at", "", "Apply the rules for this day, e.g. 2027-03-15: what would happen if nothing changed?")
	minDays := fs.String("min-days", "", "CI gate: exit 1 if a certificate is valid for fewer days than this")
	policy := fs.String("policy", "", "Compare the TLS settings with a TLSRef 6.0 guideline: modern or intermediate")
	timeout := fs.Duration("timeout", 10*time.Second, "Time limit for one connection")
	hostTimeout := fs.Duration("host-timeout", 0, "Time limit for one server, all connections together; what is left then counts as not checked (default: six times --timeout)")
	concurrency := fs.Int("concurrency", 8, "Hosts to check at the same time (1-32); each gets two connections at most")
	offline := fs.Bool("offline", false, "Talk only to the servers: no logs, revocation lists, CAA records or renewal windows")
	resolver := fs.String("resolver", "", "DNS server for CAA and alias records, e.g. 10.0.0.53 (default: DNS over HTTPS from Cloudflare, then Google, then this machine's DNS server)")
	lang := fs.String("lang", "", "Report language: en (default) or tr (Turkish); PADLOCKGO_LANG works too")
	only := fs.String("only", "", "Comma-separated checks or rule IDs to run (see padlockgo rules)")
	skip := fs.String("skip", "", "Comma-separated checks or rule IDs to skip")
	failOn := fs.String("fail-on", "", "CI gate: exit 1 if a finding at or above this severity exists (info|low|medium|high|critical)")
	minSeverity := fs.String("min-severity", "info", "Hide terminal findings below this severity (exported reports keep everything)")
	baselinePath := fs.String("baseline", "", "Previous PadlockGo JSON report: known findings are marked and don't fail the gate")
	htmlPath := fs.String("html", "", "Write a standalone HTML report to this file")
	outputFormat := fs.String("output-format", "", "Comma-separated report formats: json,sarif,markdown,junit,html,gitlab (Code Quality),github (annotations, to stdout)")
	outputFile := fs.String("output-file", "", "File for a single --output-format, or '-' for stdout")
	outputDir := fs.String("output-dir", reporter.DefaultOutputDir, "Directory for reports when --output-file is not set")
	badgePath := fs.String("badge", "", "Write an SVG badge (score and verdict) to this file, e.g. for your README")
	configPath := fs.String("config", "", "Config file (default: .padlockgo.yml in the current directory, if present)")
	githubSummary := fs.Bool("github-summary", false, "Append a Markdown summary to $GITHUB_STEP_SUMMARY (automatic when the variable is set)")
	fs.Bool("no-tui", false, "Accepted for compatibility with vulngo and tensgo; a check never opens the interactive view")
	showVersion := fs.Bool("version", false, "Print version and exit")
	fs.BoolVar(showVersion, "v", false, "Print version and exit")

	// Hosts may stand anywhere: padlockgo example.com --fail-on high, or
	// padlockgo --fail-on high example.com.
	var names []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				printUsage(os.Stdout, fs)
				return exitOK
			}
			return fail("%v (see padlockgo -h)", err)
		}
		if rest = fs.Args(); len(rest) == 0 {
			break
		}
		names, rest = append(names, rest[0]), rest[1:]
	}
	if *showVersion {
		printVersion()
		return exitOK
	}

	// Validate everything before the first connection.
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return fail("%v", err)
	}
	if err := applyConfig(fs, cfg); err != nil {
		return fail("%v", err)
	}
	if strings.TrimSpace(*lang) != "" {
		if err := i18n.SetLang(*lang); err != nil {
			return fail("--lang: %v", err)
		}
	}
	opts := analyze.Options{MaxHosts: *maxHosts, StrictHosts: *strictHosts, Timeout: *timeout, HostTimeout: *hostTimeout, Concurrency: *concurrency, Offline: *offline,
		Resolver: strings.TrimSpace(*resolver), Only: splitCSV(*only), Skip: splitCSV(*skip), Policy: strings.ToLower(strings.TrimSpace(*policy))}
	switch {
	case *maxHosts < 1 || *maxHosts > 5000:
		return fail("--max-hosts must be a number from 1 to 5000, got %d", *maxHosts)
	case *concurrency < 1 || *concurrency > 32:
		return fail("--concurrency must be a number from 1 to 32, got %d", *concurrency)
	case *timeout < time.Second || *timeout > 2*time.Minute:
		return fail("--timeout must be between 1s and 2m, got %s", *timeout)
	case *hostTimeout != 0 && (*hostTimeout < *timeout || *hostTimeout > time.Hour):
		return fail("--host-timeout must be between --timeout (%s) and 1h, got %s", *timeout, *hostTimeout)
	case opts.Policy != "" && !slices.Contains(rules.Policies, opts.Policy):
		return fail("--policy must be %s, got %q", strings.Join(rules.Policies, " or "), opts.Policy)
	case *noDiscover && *forceDiscover:
		return fail("--discover and --no-discover contradict each other")
	}
	ignored := []string{}
	if cfg != nil {
		for _, s := range cfg.ignore {
			ignored = append(ignored, s.Rule)
		}
	}
	for _, p := range slices.Concat(opts.Only, opts.Skip, ignored) {
		if !slices.ContainsFunc(analyze.Rules(), func(r scanner.Rule) bool { return analyze.Matches(p, r.ID) }) {
			return fail("no rule or check is called %q (see padlockgo rules)", p)
		}
	}
	if *at != "" {
		if opts.At, err = time.Parse("2006-01-02", strings.TrimSpace(*at)); err != nil {
			return fail("--at must be a day like 2027-03-15, got %q", *at)
		}
	}
	if *caFile != "" {
		if opts.CAs, err = certfile.CAs(*caFile); err != nil {
			return fail("--ca-file: %v", err)
		}
	}
	gateEnabled, threshold := strings.TrimSpace(*failOn) != "", scanner.SeverityHigh
	if gateEnabled {
		if threshold, err = scanner.ParseSeverity(*failOn); err != nil {
			return fail("--fail-on: %v", err)
		}
	}
	days := -1
	if *minDays != "" {
		if days, err = strconv.Atoi(strings.TrimSpace(*minDays)); err != nil || days < 0 {
			return fail("--min-days must be a whole number of days, got %q", *minDays)
		}
	}
	minSev, err := scanner.ParseSeverity(*minSeverity)
	if err != nil {
		return fail("--min-severity: %v", err)
	}
	formats, err := reporter.ParseFormats(*outputFormat)
	if err != nil {
		return fail("%v", err)
	}
	if strings.TrimSpace(*outputFile) != "" && len(formats) != 1 {
		return fail("--output-file needs exactly one --output-format; use --output-dir for several")
	}
	summaryPath := strings.TrimSpace(os.Getenv("GITHUB_STEP_SUMMARY"))
	if *githubSummary && summaryPath == "" {
		return fail("--github-summary was set but GITHUB_STEP_SUMMARY is empty")
	}
	var baseline map[string]bool
	if strings.TrimSpace(*baselinePath) != "" {
		if baseline, err = reporter.LoadBaseline(*baselinePath); err != nil {
			return fail("%v", err)
		}
	}

	if err := collectTargets(&opts, names, cfg, *hostsFile, *keyFile, *forceDiscover, !*noDiscover); err != nil {
		return fail("%v", err)
	}
	if *keyFile != "" && len(opts.Files) != 1 {
		return fail("--key needs one certificate file, for example: padlockgo fullchain.pem --key privkey.pem")
	}

	// When a report goes to stdout, everything for people moves to stderr so
	// `--output-file - | jq` reads valid JSON.
	toStdout := strings.TrimSpace(*outputFile) == "-"
	human := os.Stdout
	if toStdout {
		human = os.Stderr
	}
	progress := reporter.ProgressLog
	if isTerminal(os.Stderr) {
		progress = reporter.ProgressLine
	}
	var clear func()
	opts.Progress, clear = progress(os.Stderr)
	rep, err := analyze.Run(ctx, opts)
	clear()
	if err != nil {
		return fail("%v", err)
	}
	reporter.Localize(rep)
	if cfg != nil {
		expired, unused := rep.ApplySuppressions(cfg.ignore, time.Now())
		for _, s := range unused {
			notice("Note: the ignore entry for %s in %s matched nothing; if the problem is fixed, remove it", strings.TrimSpace(s.Rule+" "+s.URL), cfg.path)
		}
		for _, s := range expired {
			notice("Warning: the ignore entry for %s in %s expired on %s, so its findings are reported again", s.Rule, cfg.path, i18n.Date(s.Until))
		}
	}
	rep.ApplyBaseline(baseline)
	gates := scanner.Gates{Severity: scanner.EvaluateGate(rep, gateEnabled, threshold)}
	if days >= 0 {
		gates.Limits = append(gates.Limits, scanner.MinDays(rep, days))
	}

	st := theme.New(lipgloss.NewRenderer(human))
	reporter.RenderTerminal(human, st, rep, gates, reporter.TerminalOptions{Width: reporter.TerminalWidth(human), MinSeverity: minSev})

	code := exitOK
	write := func(saved, path string, data []byte, err error) {
		if err == nil {
			err = reporter.WriteFile(path, data)
		}
		if err != nil {
			code = fail("%s: %v", path, err)
			return
		}
		fmt.Fprintln(human, i18n.Tf(saved, path))
	}
	if *badgePath != "" {
		write(i18n.N("Badge written to %s"), *badgePath, reporter.RenderBadge(rep), nil)
	}
	if *htmlPath != "" {
		data, err := reporter.RenderHTML(rep, gates)
		write(i18n.N("HTML report written to %s"), *htmlPath, data, err)
	} else if !toStdout && len(rep.Findings) > 0 && !slices.Contains(formats, "html") {
		fmt.Fprintln(human, st.Hint.Render(" "+i18n.T("Tip: Save an interactive report with filters using --html report.html")))
	}
	written, err := reporter.ExportReports(rep, gates, formats, *outputFile, *outputDir, os.Stdout)
	if err != nil {
		code = fail("%v", err)
	}
	for _, dest := range written {
		if dest != "stdout" {
			fmt.Fprintln(human, i18n.Tf("Report written to %s", dest))
		}
	}
	if summaryPath != "" {
		if err := reporter.AppendGitHubStepSummary(rep, gates, summaryPath); err != nil {
			code = fail("%v", err)
		}
	}

	switch {
	case code != exitOK:
		return code
	case rep.Interrupted:
		notice("Interrupted: the results above are partial.")
		return exitInterrupted
	case rep.Coverage.Checked == 0:
		// Finding nothing because nothing answered is not a pass.
		return fail("not a single server could be checked")
	case !gates.Passed():
		return exitGateFailed
	}
	return exitOK
}

// collectTargets joins the command line, the config file and the hosts file.
func collectTargets(opts *analyze.Options, names []string, cfg *fileConfig, hostsFile, key string, force, auto bool) error {
	for _, n := range names {
		if err := addTarget(opts, n, key, force, auto, false); err != nil {
			return err
		}
	}
	// place remembers where a host is written down, for SARIF and GitLab.
	place := func(before int, file string, line int) {
		for i := before; i < len(opts.Targets); i++ {
			opts.Targets[i].File, opts.Targets[i].Line = filepath.ToSlash(file), line
		}
	}
	if len(names) == 0 && cfg != nil {
		for i, n := range cfg.lists["targets"] {
			before := len(opts.Targets)
			if err := addTarget(opts, n, key, force, auto, false); err != nil {
				return fmt.Errorf("%s: %s: %w", cfg.path, i18n.Tf("line %d", cfg.targetLines[i]), err)
			}
			place(before, cfg.path, cfg.targetLines[i])
		}
	}
	if hostsFile != "" {
		raw, err := os.ReadFile(hostsFile)
		if err != nil {
			return fmt.Errorf("--hosts-file: %w", err)
		}
		for i, line := range strings.Split(strings.TrimPrefix(string(raw), "\ufeff"), "\n") {
			line, _, _ = strings.Cut(line, "#")
			if line = strings.TrimSpace(line); line == "" {
				continue
			}
			before := len(opts.Targets)
			if err := addTarget(opts, line, "", false, false, true); err != nil {
				return fmt.Errorf("%s: %s: %w", hostsFile, i18n.Tf("line %d", i+1), err)
			}
			place(before, hostsFile, i+1)
		}
	}
	if len(opts.Targets)+len(opts.Files) == 0 {
		return errors.New(i18n.T("name a domain, for example: padlockgo example.com (see padlockgo -h)"))
	}
	switch {
	case len(names) > 0:
		opts.Name = strings.Join(names, ", ")
	case cfg != nil && len(cfg.lists["targets"]) > 0:
		opts.Name = strings.Join(cfg.lists["targets"], ", ")
	default:
		opts.Name = hostsFile
	}
	return nil
}

// runDiscover prints the hosts of a domain, one per line, for --hosts-file.
func runDiscover(ctx context.Context, args []string) int {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return fail("usage: padlockgo discover example.com > hosts.txt")
	}
	t, _, err := analyze.ParseTarget(args[0])
	if err != nil {
		return fail("%v", err)
	}
	notice("Looking up hosts of %s in the public logs…", t.Host)
	res := discover.New(analyze.UserAgent()).Domain(ctx, t.Host, time.Now())
	for _, s := range res.Sources {
		line := fmt.Sprintf("%s: %s", s.Name, s.Status)
		if s.Status == "ok" {
			line += fmt.Sprintf(", %d host(s)", s.Names)
		}
		if s.Note != "" {
			line += " (" + s.Note + ")"
		}
		fmt.Fprintln(os.Stderr, line)
	}
	if !res.OK() {
		return fail("no source answered; try again later or set PADLOCKGO_CERTSPOTTER_TOKEN")
	}
	if !slices.Contains(res.Hosts, t.Host) {
		fmt.Println(t.Host)
	}
	for _, h := range res.Hosts {
		fmt.Println(h)
	}
	if len(res.Wildcards) > 0 {
		notice("Hosts below %s are not in the logs by name; add them by hand.", strings.Join(res.Wildcards, ", "))
	}
	return exitOK
}

// runUpdate downloads the root stores, CT logs and CAA names.
func runUpdate(ctx context.Context) int {
	path, err := data.CachePath()
	if err != nil {
		return fail("%v", err)
	}
	fmt.Println("Downloading the root stores of Chrome, Mozilla, Apple and Microsoft, the CT logs and the CAA names…")
	f := netguard.NewFetcher(2*time.Minute, analyze.UserAgent())
	b, err := data.Build(ctx, func(ctx context.Context, _, url string) ([]byte, error) {
		raw, _, err := f.Get(ctx, url, 32<<20)
		return raw, err
	}, time.Now())
	if err != nil {
		return fail("update: %v; the data you have stays in use", err)
	}
	raw, err := b.Encode()
	if err != nil {
		return fail("update: %v; the data you have stays in use", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fail("%v", err)
	}
	// Rename, so a run at the same time never reads half a file.
	tmp := path + ".new"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return fail("%v", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fail("%v", err)
	}
	fmt.Printf("%d roots, %d CT logs and %d CAs saved to %s\n", len(b.Roots), len(b.Logs), len(b.CAA), path)
	return exitOK
}

func runRules(args []string) int {
	if len(args) > 1 {
		return fail("usage: padlockgo rules [ID]")
	}
	for _, r := range analyze.Rules() {
		if len(args) == 1 && args[0] != r.ID && args[0] != string(r.Category) {
			continue
		}
		if t, ok := i18n.Rule(r.ID); ok {
			r.Title, r.Description, r.Remediation = t.Title, t.Description, t.Remediation
		}
		fmt.Printf("%s  %s  [%s]\n", r.ID, strings.ToUpper(r.Severity.String()), r.Category.Label())
		fmt.Printf("  %s\n  %s\n  %s%s\n", r.Title, r.Description, i18n.T("Fix: "), r.Remediation)
		for _, ref := range r.References {
			fmt.Printf("  %s\n", ref)
		}
		if len(args) == 1 && args[0] == r.ID {
			return exitOK
		}
	}
	if len(args) == 1 && !slices.ContainsFunc(analyze.Rules(), func(r scanner.Rule) bool { return args[0] == string(r.Category) }) {
		return fail("no rule %q", args[0])
	}
	return exitOK
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// fail prints an error in the language of the report.
func fail(format string, a ...any) int {
	notice(i18n.T("Error: ")+"%s", i18n.Tf(format, a...))
	return exitError
}

// notice prints a line next to the report.
func notice(format string, a ...any) {
	fmt.Fprintln(os.Stderr, i18n.Tf(format, a...))
}

func printVersion() {
	fmt.Printf("PadlockGo %s (by Larch Studios)\n", version.String())
	if b, err := data.Load(); err == nil {
		fmt.Printf("root stores and CT logs from %s\n", b.BuiltAt.Format("2006-01-02"))
	}
}

func printUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(w, `PadlockGo %s - certificate, TLS and HTTPS gate for your domains (by Larch Studios)

Usage:
  padlockgo                               interactive mode (also: double-click padlockgo.exe)
  padlockgo example.com                   find the hosts of a domain and check them
  padlockgo www.example.com               check one host
  padlockgo smtp://mail.example.com       STARTTLS: smtp, imap, pop3, ftp, ldap, xmpp, irc, rdp, postgres, ...
  padlockgo mysql://db.example.com        Few connections: the server counts them and may block you
  padlockgo fullchain.pem --key key.pem   check a certificate before you install it
  padlockgo example.com --fail-on high    CI gate: exit 1 on high/critical findings
  padlockgo example.com --at 2027-03-15   what would break by that day?
  padlockgo discover example.com          print the hosts of a domain, for --hosts-file
  padlockgo rules [ID]                    list the rules, or explain one
  padlockgo update                        download current root stores and CT logs
  padlockgo install                       add PadlockGo to your command line (user PATH)
  padlockgo version

Exit codes: 0 ok, 1 gate failed, 2 error or nothing could be checked, 130 interrupted.

Flags:
`, version.String())
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(io.Discard)
}
