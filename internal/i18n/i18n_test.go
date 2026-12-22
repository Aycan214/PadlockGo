package i18n_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Aycan214/certgate/internal/analyze"
	"github.com/Aycan214/certgate/internal/i18n"
	"github.com/Aycan214/certgate/internal/reporter"
	"github.com/Aycan214/certgate/internal/scanner"
)

var (
	templateText = regexp.MustCompile(`\{\{tf? "([^"]+)"`)
	verb         = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)
)

// uiTexts collects every text the program passes to i18n, plus those it
// looks up through a variable.
func uiTexts(t *testing.T) []string {
	t.Helper()
	out := []string{reporter.Disclaimer, "default", "entered by hand", "password", "small", "large", "huge",
		"certgate could not see the whole picture here (for example the table's size). Check it by hand first; don't hand it to an agent to fix blindly.",
		"No issues found.", "No issues found in what was checked."}
	for _, s := range scanner.AllSeverities {
		out = append(out, s.String(), strings.ToUpper(s.String()))
	}
	for _, c := range scanner.AllCategories {
		out = append(out, c.Name())
	}
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, _ := sel.X.(*ast.Ident)
			text := call.Args[0]
			switch {
			case pkg != nil && pkg.Name == "i18n" && (sel.Sel.Name == "T" || sel.Sel.Name == "Tf"):
			case sel.Sel.Name == "note" && len(call.Args) > 1: // ignore.File.note translates its format
				text = call.Args[1]
			default:
				return true
			}
			if lit, ok := text.(*ast.BasicLit); ok {
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, s)
			}
			return true
		})
		src, err := os.ReadFile(p)
		for _, m := range templateText.FindAllStringSubmatch(string(src), -1) {
			out = append(out, m[1])
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestTurkishIsComplete(t *testing.T) {
	if err := i18n.LoadError(); err != nil {
		t.Fatal(err)
	}
	rules, ui := i18n.Catalog("tr")
	texts := uiTexts(t)
	for _, s := range texts {
		tr := ui[s]
		if tr == "" {
			t.Errorf("ui.json has no Turkish for %q", s)
			continue
		}
		if a, b := verb.FindAllString(s, -1), verb.FindAllString(tr, -1); !slices.Equal(a, b) {
			t.Errorf("%q has verbs %v, its translation %v", s, a, b)
		}
	}
	for s := range ui {
		if !slices.Contains(texts, s) {
			t.Errorf("ui.json translates %q, which the program no longer uses", s)
		}
	}
	for _, r := range analyze.Rules() {
		if tr := rules[r.ID]; tr.Title == "" || tr.Description == "" || tr.Remediation == "" {
			t.Errorf("rule %s is not fully translated", r.ID)
		}
	}
}

func TestSetLang(t *testing.T) {
	defer i18n.SetLang("en")
	if err := i18n.SetLang("de"); err == nil {
		t.Error("an unknown language was accepted")
	}
	if err := i18n.SetLang(" TR "); err != nil || i18n.T("READY") != "HAZIR" {
		t.Errorf("err=%v READY=%q", err, i18n.T("READY"))
	}
}
