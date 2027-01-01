package checks

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A quote inside a heredoc/nowdoc body must not desync the string scanner. The
// old strip functions only knew '...' and "..." quotes, so an apostrophe in a
// heredoc body opened a phantom string that swallowed the real eval/decode call
// after the heredoc -- hiding a genuine webshell from the structural detectors.
func TestAnalyzePHPContent_EvalAfterHeredocWithQuote(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "h.php")
	content := "<?php\n" +
		"$tpl = <<<EOT\n" +
		"it's a \"templated\" banner line\n" +
		"EOT;\n" +
		"eval(base64_decode($_POST['c']));\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	r := analyzePHPContent(path)
	if r.check == "" {
		t.Fatalf("eval(base64_decode($_POST)) after a heredoc must still be detected; got no finding (details=%q)", r.details)
	}
}

func TestAnalyzePHPContent_EvalAfterHeredocCaseVariantBodyLine(t *testing.T) {
	res := analyzePHPString(t, "<?php\n"+
		"$tpl = <<<EOT\n"+
		"eot;\n"+
		"it's still string body\n"+
		"EOT;\n"+
		"eval(base64_decode($_POST['c']));\n")
	if !strings.Contains(res.details, "eval() directly wrapping encoding/compression function") {
		t.Fatalf("case-variant body line must not close heredoc before post-heredoc eval; details=%q", res.details)
	}
}

func TestAnalyzePHPContent_ContentSignalInsideHeredocStillScanned(t *testing.T) {
	res := analyzePHPString(t, "<?php\n"+
		"$tpl = <<<'EOT'\n"+
		"https://pastebin.com/raw/abc\n"+
		"EOT;\n")
	if !strings.Contains(res.details, "remote payload URL") {
		t.Fatalf("content signals inside heredoc body must still be scanned; details=%q", res.details)
	}
}

// stripPHPStringsFromCode must blank a heredoc body so its contents are not
// analysed as code, and a nowdoc must behave the same.
func TestStripPHPStringsFromCode_BlanksHeredoc(t *testing.T) {
	cases := []struct{ name, code string }{
		{"heredoc", "$a = <<<EOT\nsystem($_GET[c]);\nEOT;\n$b = 1;\n"},
		{"nowdoc", "$a = <<<'EOT'\nsystem($_GET[c]);\nEOT;\n$b = 1;\n"},
		{"indented close (7.3+)", "$a = <<<EOT\n    system($_GET[c]);\n    EOT;\n$b = 1;\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := stripPHPStringsFromCode(c.code)
			if containsToken(got, "system") {
				t.Errorf("heredoc body leaked into stripped code: %q", got)
			}
			// Code after the heredoc must survive.
			if !containsToken(got, "$b") {
				t.Errorf("code after heredoc was lost: %q", got)
			}
		})
	}
}

// stripPHPCommentsFromCode must keep a heredoc verbatim (it is string data, not
// a comment) so a '#' or '//' inside the body is not mistaken for a comment.
func TestStripPHPCommentsFromCode_KeepsHeredocBody(t *testing.T) {
	code := "$a = <<<EOT\n# not a comment\nhttp://evil.example/x // also not\nEOT;\n$b = 1;\n"
	got := stripPHPCommentsFromCode(code)
	if !containsToken(got, "evil.example") {
		t.Errorf("heredoc body must survive comment stripping: %q", got)
	}
}

func TestPHPHeredocOpenRejectsNonOpeners(t *testing.T) {
	cases := []string{
		"$x = $a << $b;\n",
		"$x = $a < $b;\n",
		"$x = <<<<EOT\nbody\nEOT;\n",
		"$x = <<<123\nbody\n123;\n",
		"$x = <<<EOT \nbody\nEOT;\n",
		"$x = <<<'EOT'\t\r\nbody\r\nEOT;\r\n",
	}
	for _, code := range cases {
		t.Run(code, func(t *testing.T) {
			for i := 0; i < len(code); i++ {
				if label, _, ok := phpHeredocOpen(code, i); ok {
					t.Fatalf("non-opener at offset %d parsed as heredoc label %q", i, label)
				}
			}
		})
	}
}

func TestPHPHeredocEndRequiresExactCaseSensitiveLabel(t *testing.T) {
	code := "<<<EOT\nEOTHER\neot;\n  EOT;\n$after = 1;\n"
	label, bodyStart, ok := phpHeredocOpen(code, 0)
	if !ok {
		t.Fatal("expected heredoc opener")
	}
	end := phpHeredocEnd(code, bodyStart, label)
	if got := code[end:]; !strings.HasPrefix(got, ";\n$after") {
		t.Fatalf("heredoc closed at wrong label; suffix=%q", got)
	}
}

func TestPHPHeredocEndUnterminatedConsumesEOF(t *testing.T) {
	code := "<<<EOT\nbody\n"
	label, bodyStart, ok := phpHeredocOpen(code, 0)
	if !ok {
		t.Fatal("expected heredoc opener")
	}
	if end := phpHeredocEnd(code, bodyStart, label); end != len(code) {
		t.Fatalf("unterminated heredoc end=%d, want %d", end, len(code))
	}
}

func TestPHPHeredocEndAtStartOfBody(t *testing.T) {
	const code = "END;\n"
	if got := phpHeredocEnd(code, 0, "END"); got != len("END") {
		t.Errorf("empty body ends at %d, want 3", got)
	}
}

func containsToken(s, tok string) bool {
	return len(s) > 0 && len(tok) > 0 && indexToken(s, tok) >= 0
}

func indexToken(s, tok string) int {
	for i := 0; i+len(tok) <= len(s); i++ {
		if s[i:i+len(tok)] == tok {
			return i
		}
	}
	return -1
}

// PHP runs the last line of each source. A heredoc read differently leaves its
// quote open and hides that line.
func TestCodeBehindAnyHeredocIsJudged(t *testing.T) {
	parallelWithoutCoverage(t)
	const want = "eval() directly wrapping encoding/compression function"
	for name, heredoc := range map[string]string{
		"label in UTF-8":           "<<<\xc3\x89\nit's\n\xc3\x89",
		"label goes on in UTF-8":   "<<<A\nA\xc3\x89 it's\nA",
		"behind a shift":           "1 <<<<<A\n7 it's\nA",
		"label in an expression":   "<<<A\n{$a['\nA']}\nA",
		"label in a nested string": "<<<A\n ${a[\"{$b['\nA']}\n A\"]}\n A",
		"nested heredoc":           "<<<A\n{$a[<<<B\n{$b['\nB\nA']}\nB]}\nA",
		"nested nowdoc":            "<<<A\n{$a[<<<'B'\n{$b['\nA\nB]}\nA",
		"escaped expression":       "<<<A\n\\{$a->b['\nA",
		"backslash before a break": "<<<A\nit's \\\nA",
		"expression in a nowdoc":   "<<<'A'\n{$a['\nA",
	} {
		for _, pad := range []int{0, phpContentReadSize + phpContentTailSize} {
			src := "<?php\n$x = " + heredoc + ";\n" + strings.Repeat("\n", pad) + tailRequestShell
			if got := analyzePHPString(t, src); !slices.Contains(got.indicators, want) {
				t.Errorf("%s, %d bytes: indicators %q", name, len(src), got.indicators)
			}
		}
	}
}

// PHP can leave scripting mode in an anonymous function called from a
// string expression. The page text belongs to the function, including any
// quotes, braces and lines that look like the enclosing heredoc label.
func TestPHPInterpolatedPageText(t *testing.T) {
	const expression = "{$view->render(function () { ?>it's }\nPAGE\n<?php return 1; })}"
	for _, value := range []string{
		"<<<PAGE\n" + expression + "\nPAGE",
		"\"" + expression + "\"",
		"<<<PAGE\n{$a[<<<NESTED\n" + expression + "\nNESTED]}\nPAGE",
	} {
		src := "<?php $s = " + value + "; $after = 2;"
		got := PHPRequestFlowStructure(src)
		if len(got) != len(src) || strings.Contains(got, "it's") || !strings.Contains(got, "return 1;") || !strings.HasSuffix(got, "; $after = 2;") {
			t.Errorf("%q: structure %q", value, got)
		}
		if opening, _, ok := phpTailOpening(strings.NewReader(src), int64(len(src)), 0); !ok || opening != "<?php\n" {
			t.Errorf("%q: opening %q, ok=%t", value, opening, ok)
		}
	}
}

func TestPHPShortTagsInInterpolatedPageText(t *testing.T) {
	const src = "<?php $s = <<<PAGE\n{$a(function () { ?>page<? echo 1; ?><?php return 2; })}\nPAGE;"
	if phpWithoutOutput(src) {
		t.Error("nested page output counted as an empty page")
	}
	views := phpShortTagViews(src)
	if len(views) != 2 || views[0] != src || len(views[1]) != len(src) {
		t.Fatalf("short tag views: %q", views)
	}
	for i, view := range views {
		code := PHPRequestFlowStructure(view)
		if strings.Contains(code, "echo 1;") != (i == 0) || !strings.Contains(code, "return 2;") {
			t.Errorf("short tag view %d: %q", i, code)
		}
		marked := phpCodeBytes(view)
		if marked[strings.Index(src, "page")] || marked[strings.Index(src, "echo")] != (i == 0) || !marked[strings.Index(src, "return")] {
			t.Errorf("short tag view %d: cleaner and scanner disagree about page text", i)
		}
	}
}

func TestPHPCleaningBoundaryInHeredoc(t *testing.T) {
	src := "<?php $s = <<<PAGE\nexample eval(" + strings.Repeat("x", 120) +
		")\n{$a(function () { ?><?php return 2; })}\nPAGE;\n"
	if got := suspectFirstBlock(src); got != nil {
		t.Errorf("split an embedded function at %v", got)
	}
	if previous, last := phpCloseTagEnds(src); previous != -1 || last != -1 {
		t.Errorf("nested tag counted as an outer boundary: %d, %d", previous, last)
	}
}

func TestPHPHeredocConsumers(t *testing.T) {
	const (
		label    = "\xc3\x89"
		other    = "\xc3\xa9"
		open     = "$sample = <<<'" + label + "'\n" + other + ";\n"
		closeDoc = "\n" + label + ";\n"
		read     = "$_POST['password'];"
		markup   = " ?> <h1>Dropbox settings</h1><form><input type=password></form>"
		cloak    = "nocache_headers(); $agent = $_SERVER['HTTP_USER_AGENT']; $bot = 'Googlebot';"
	)
	t.Run("phishing", func(t *testing.T) {
		for _, tc := range []struct {
			body, after string
			capture     bool
		}{
			{read, "", false},
			{"it's an example", read, true},
		} {
			src := "<?php " + open + tc.body + closeDoc + tc.after + markup
			if got := analyzePHPPhishingContent(src); (got != nil) != tc.capture {
				t.Errorf("body %q: result %+v, want capture=%t", tc.body, got, tc.capture)
			}
		}
	})
	t.Run("stored cloak", func(t *testing.T) {
		if cache, bots := storedCloakComponents([]byte(open + cloak + closeDoc)); len(cache)+len(bots) != 0 {
			t.Errorf("literal markers reported: %q, %q", cache, bots)
		}
		if cache, bots := storedCloakComponents([]byte(open + "it's an example" + closeDoc + cloak)); !slices.Equal(cache, []string{"nocache_headers"}) || !slices.Equal(bots, []string{"googlebot"}) {
			t.Errorf("code after literal: %q, %q", cache, bots)
		}
	})
	t.Run("cleaning", func(t *testing.T) {
		const include = "@include('/tmp/x.php');"
		before := "<?php\n" + open + include + closeDoc + "echo $sample;\n"
		if got, _, err := surgicalClean([]byte(before)); err == nil || got != "" || removesWholeFile(err) {
			t.Errorf("cleaned literal: %q, %v", got, err)
		}
		site := "<?php\n" + open + "it's an example" + closeDoc + "echo $sample;\n"
		if got, _, err := surgicalClean([]byte(site + include + "\n")); err != nil || got != site {
			t.Errorf("clean after literal: %q, %v", got, err)
		}
	})
}

func TestPHPTailHeredocExamples(t *testing.T) {
	parallelWithoutCoverage(t)
	const (
		examples = "include $_GET['p']; assert($_POST['x']); `echo $_GET[0]`;"
		end      = "\nEXAMPLE;\n"
	)
	for _, pad := range []int{0, phpContentReadSize + phpContentTailSize} {
		start := "<?php $doc = <<<'EXAMPLE'\n" + strings.Repeat(" ", pad)
		if got := analyzePHPString(t, start+examples+end); got.severity >= 0 {
			t.Errorf("%d: literal example reported as code: %q", pad, got.indicators)
		}
		want := []string{"eval() of request input", indicatorRequestShell,
			"include/require of request input or remote/data wrapper", "code-eval primitive (assert/create_function) with request input"}
		if got := analyzePHPString(t, start+"it's an example"+end+examples); !slices.Equal(got.indicators, want) {
			t.Errorf("%d: missing code after literal: %q", pad, got.indicators)
		}
		src := "<?php $doc = <<<EXAMPLE\n" + strings.Repeat(" ", pad) +
			"it's {$a[include $_GET['p']]} {$a[assert($_POST['x'])]}" + end
		got := analyzePHPString(t, src)
		if !slices.Contains(got.indicators, want[2]) || !slices.Contains(got.indicators, want[3]) {
			t.Errorf("%d: missing code in interpolation: %q", pad, got.indicators)
		}
	}
}

func TestPHPTailHeredocCallable(t *testing.T) {
	parallelWithoutCoverage(t)
	const (
		build     = `$name = "\x65"."\x78"."\x65";` + "\n"
		call      = "call_user_func($name, 1);"
		end       = "\nEXAMPLE;\nbase64_decode($input);\n"
		indicator = "variable function call with decoder and obfuscation"
	)
	for _, pad := range []int{0, phpContentReadSize + phpContentTailSize} {
		start := "<?php $doc = <<<'EXAMPLE'\n" + strings.Repeat(" ", pad)
		for _, tc := range []struct {
			body, after string
			want        bool
		}{
			{tailHiddenCall, "", false},
			{build, call, false},
			{"it's an example", build + call, true},
		} {
			got := analyzePHPString(t, start+tc.body+end+tc.after)
			if slices.Contains(got.indicators, indicator) != tc.want {
				t.Errorf("%d: body %q, after %q: %q, want callback=%t", pad, tc.body, tc.after, got.indicators, tc.want)
			}
		}
		src := "<?php call_user_func(<<<'EXAMPLE'\n" + strings.Repeat(" ", pad) +
			tailHiddenCall + "\nEXAMPLE\n, 1); base64_decode($input);"
		if got := analyzePHPString(t, src); got.severity >= 0 {
			t.Errorf("%d: literal callback text flagged: %q", pad, got.indicators)
		}
	}
}
