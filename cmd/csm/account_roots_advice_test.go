package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// An account_roots entry without a root-controlled directory above it makes
// doctor fail. So every text that recommends an entry uses the shared
// condition. A new text that names account_roots fails here until it does,
// or until it is listed as no recommendation.
func TestAccountRootsAdviceCarriesTheCondition(t *testing.T) {
	notAdvice := map[string]string{
		"account_roots pattern could not be fully expanded":                                                                   "a reason",
		"account_roots pattern matches no directory":                                                                          "a reason",
		"Create the directory or correct the account_roots entry.":                                                            "corrects an entry",
		"Correct this entry. Until then CSM refuses manual fixes and restores under every account_roots entry outside /home.": "corrects an entry",
		"; no running Apache or Nginx declares an existing site directory and account_roots adds none":                        "a message",
		". Do not add the site to account_roots before that.":                                                                 "a warning",
		"if CSM may change files there, add it to account_roots and install the output of csm systemd-roots":                  "the command has just checked the directories",
	}
	advice := 0
	for _, dir := range []string{".", "../../internal/checks"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %d files, %v", dir, len(files), err)
		}
		for _, name := range files {
			source, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(name, "_test.go") || !strings.Contains(string(source), "account_roots") {
				continue
			}
			set := token.NewFileSet()
			file, err := parser.ParseFile(set, name, source, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				expr, ok := n.(ast.Expr)
				if !ok {
					return true
				}
				if sum, isSum := expr.(*ast.BinaryExpr); isSum && sum.Op != token.ADD {
					return true
				} else if _, isLit := expr.(*ast.BasicLit); !isSum && !isLit {
					return true
				}
				// The whole concatenation counts, so do not visit its parts.
				named, conditioned := false, false
				ast.Inspect(expr, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.Ident:
						conditioned = conditioned || n.Name == "AccountRootsCondition"
					case *ast.BasicLit:
						if n.Kind != token.STRING {
							return true
						}
						text, err := strconv.Unquote(n.Value)
						if err != nil {
							t.Fatal(err)
						}
						if _, known := notAdvice[text]; known {
							delete(notAdvice, text)
						} else if strings.Contains(text, "account_roots") && strings.Contains(text, " ") {
							named = true
						}
					}
					return true
				})
				if named {
					advice++
					if !conditioned {
						t.Errorf("%s names account_roots without checks.AccountRootsCondition", set.Position(expr.Pos()))
					}
				}
				return false
			})
		}
	}
	if advice == 0 {
		t.Error("found no text that recommends account_roots")
	}
	for text := range notAdvice {
		t.Errorf("listed as no recommendation, but not in the code: %q", text)
	}
}
