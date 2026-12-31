//go:build yara

package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/corpusgate"
	"github.com/pidginhost/csm/internal/yara"
)

// TestYARAResponseAgainstCleanCorpus is the dry run of the automatic response
// to YARA matches. A finding on clean code costs a look, a move costs a site,
// so no file of any pinned release may meet the whole bar.
func TestYARAResponseAgainstCleanCorpus(t *testing.T) {
	var roots []string
	for _, env := range []string{"YARA_FP_CORPUS", "PHPTAINT_LIBRARIES"} {
		root, err := corpusgate.Root(env)
		if err != nil {
			t.Fatal(err)
		}
		if root == "" {
			t.Skip(env + " not set")
		}
		roots = append(roots, root)
	}
	scanner, _ := shippedRules(t)
	sources, _, err := yara.ReadSources(filepath.Join("..", "..", "configs"), nil)
	if err != nil {
		t.Fatal(err)
	}
	shipped := yara.ShippedRuleNames(sources)
	if len(shipped) == 0 {
		t.Fatal("no rule counts as shipped, so the run proves nothing")
	}
	report := corpusgate.Report{Engine: "yara-response", Hits: map[string]int{}, Thresholds: map[string]int{}}
	// Zeroes too, so the report names every rule the run covered.
	for name := range shipped {
		report.Hits[name] = 0
	}
	unproven := map[string]int{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil || !entry.Type().IsRegular() {
				return walkErr
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			// A larger file has no digest and never gets a response.
			if !CanFingerprintContent(info.Size()) {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			report.Scanned++
			// Realtime judges the head of a code file, the scans all of it.
			windows := [][]byte{data}
			if len(data) > RealtimeCodeHeadBytes {
				windows = append(windows, data[:RealtimeCodeHeadBytes])
			}
			acts := map[string]bool{}
			for _, window := range windows {
				matches, err := yara.ScanBytesChecked(scanner, path, window)
				if err != nil {
					return err
				}
				evidence := NewYARAEvidence(scanner)
				for _, m := range matches {
					f := scheduledYARAFinding(m, path, window, hashBytes(data))
					if f.RuleMayQuarantine {
						BindYARAResponse(&f, info, window, m.RuleName, evidence)
						acts[m.RuleName] = acts[m.RuleName] || f.RuleMayQuarantine
					}
				}
			}
			for rule, act := range acts {
				if !act {
					unproven[rule]++
					continue
				}
				report.Hits[rule]++
				t.Errorf("%s would act on %s", rule, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := report.Save(); err != nil {
		t.Fatal(err)
	}
	if err := report.Validate(); err != nil {
		t.Error(err)
	}
	if report.Scanned < 100 {
		t.Fatalf("only %d files scanned, want at least 100", report.Scanned)
	}
	t.Logf("scanned %d files; accepted rules that matched without the content proof: %v", report.Scanned, unproven)
}

func TestYARAResponseLeavesInertMatches(t *testing.T) {
	scanner, _ := shippedRules(t)
	previous := yara.Active()
	yara.SetActive(scanner)
	t.Cleanup(func() { yara.SetActive(previous) })
	// A plugin that lists shell signatures, and does what plugins do with
	// values, templates and programs.
	scannerPlugin := func(code string) string {
		return `<?php
/* Plugin Name: Example Scanner */
$signatures = array('c99shell', 'system($_GET["c"]);', 'eval(base64_decode($_POST["x"]));');
$page = (int) $_GET['page'];
` + code
	}
	const sample = "<?php system($_GET['c']); ?>"
	for name, body := range map[string]string{
		"export.sql":        "INSERT INTO samples VALUES ('" + sample + "');",
		"archive.php.bak":   sample,
		"mail.eml":          "Subject: PHP samples\n\n" + sample,
		"manual.md":         "Example\n" + sample,
		"examples.phar":     `<?php __halt_compiler(); ?>` + "\x00" + `O:31:"GuzzleHttp\Cookie\FileCookieJar" O:27:"GuzzleHttp\Cookie\SetCookie"` + sample,
		"picture.gif":       "GIF89a" + sample,
		"tool":              "\x7fELF\x00" + sample,
		"signatures.php":    "<?php $pattern = \"eval(base64_decode(\";",
		"documentation.php": "<?php /* " + sample + " */",
		"halt.php":          "<?php __halt_compiler(); " + sample,
		"diagnostics.php": `<?php
 function_exists('shell_exec'); function_exists('exec'); function_exists('system'); function_exists('popen');
 echo "Example: ini_get('disable_functions')";`,
		"status.php": `<?php
 function_exists('shell_exec'); function_exists('exec'); function_exists('system'); function_exists('popen');
 echo ini_get('disable_functions');`,
		"loader.php": "<?php // eval(base64_decode(\n echo 1;",
		"patterns.php": `<?php return array(
 'c99' => 'c99shell', 'command' => 'system($_GET["c"]);', 'packed' => 'eval(base64_decode($_POST["x"]));',
 'upload' => "passthru(\$_REQUEST['cmd']);");`,
		"security-plugin.php": `<?php
/* Plugin Name: Example Scanner */
class Example_Scanner {
	private $signatures = array('system($_GET["c"]);', 'eval(base64_decode($_POST["x"]));', "passthru(\$_REQUEST['cmd']);");
	public function filter($callback, $text) {
		return $callback($text);
	}
	public function scan($file) {
		return str_replace($this->signatures, '', $this->filter('trim', file_get_contents($file)), $found) && $found;
	}
}`,
		"plugin-callback.php":   scannerPlugin("$callback = $options['filter'];\n$text = $callback($text);"),
		"plugin-dispatch.php":   scannerPlugin("$handler = $handlers[$_GET['tab']];\n$handler();"),
		"plugin-allowed.php":    scannerPlugin("$action = $_GET['action'];\nif (in_array($action, array('list', 'edit'), true)) { $action(); }"),
		"plugin-request.php":    scannerPlugin("if (valid_options($_GET)) $_GET['filter']($_POST['text']);"),
		"plugin-default.php":    scannerPlugin("$_GET[$key] = 'trim';\n$_GET['filter']($_POST['text']);"),
		"plugin-copy.php":       scannerPlugin("$r = $_GET;\nif (in_array($r['filter'], $allowed)) $_GET['filter']($text);"),
		"plugin-include.php":    scannerPlugin("include $directory . '/view.php';"),
		"plugin-command.php":    scannerPlugin("exec('convert ' . escapeshellarg($file));"),
		"plugin-runner.php":     scannerPlugin("$run = 'exec';\n$run('convert ' . escapeshellarg($_POST['file']));"),
		"plugin-backticks.php":  scannerPlugin("echo `php -v`;"),
		"plugin-assertions.php": scannerPlugin("assert($page > 0);"),
		"plugin-snippets.php":   scannerPlugin("eval($snippet->code);"),
		"plugin-local.php":      scannerPlugin("$_get = array_map('escapeshellarg', $_GET);\nsystem($_get['file']);"),
	} {
		t.Run(name, func(t *testing.T) {
			data := append([]byte(body+"\n"), makeHighEntropyContent(t, 4096)...)
			if name == "examples.phar" {
				data = append(data, "GBMB"...)
			}
			root, _ := redirectQuarantineForFullScan(t)
			path := filepath.Join(root, name)
			writeYARATarget(t, path, data)
			matches, err := yara.ScanBytesChecked(scanner, path, data)
			if err != nil || len(matches) == 0 {
				t.Fatalf("need a real match: %v", err)
			}
			cfg := yaraResponseConfig(t)
			for _, m := range matches {
				f := testYARAFinding(t, m, path, data, hashBytes(data))
				if f.RuleMayQuarantine {
					t.Fatalf("%s allowed inert content", m.RuleName)
				}
				if actions := AutoQuarantineFiles(cfg, []alert.Finding{f}); len(actions) != 0 || !exists(path) {
					t.Fatalf("%s acted on inert content", m.RuleName)
				}
				if result, _ := (SiteTarget{}).QuarantineFindingFile(f); result.Success || !exists(path) {
					t.Fatalf("full scan moved file for %s", m.RuleName)
				}
			}
		})
	}
}

// A form that harmless code shares acts only while the rule matches the code
// itself, with strings and comments blanked.
func TestYARAResponseConfirmsRuleOnCode(t *testing.T) {
	scanner, _ := shippedRules(t)
	previous := yara.Active()
	yara.SetActive(scanner)
	t.Cleanup(func() { yara.SetActive(previous) })
	const call = `system(hex2bin($_POST['c']));`
	for name, tt := range map[string]struct {
		body string
		want bool
	}{
		"in code":           {"<?php " + call, true},
		"page before it":    {"<!DOCTYPE html><p>don't</p>\n<?php " + call, true},
		"in a string":       {"<?php $s = '" + strings.ReplaceAll(call, "'", `"`) + "'; exec($job . $_POST['c']);", false},
		"in a comment":      {"<?php /* " + call + " */ exec($job . $_POST['c']);", false},
		"after the end":     {"<?php exec($job . $_POST['c']); __halt_compiler(); " + call, false},
		"text after a page": {"<?php exec($job . $_POST['c']); ?> " + call, false},
	} {
		t.Run(name, func(t *testing.T) {
			root, _ := redirectQuarantineForFullScan(t)
			path := filepath.Join(root, "kit.php")
			data := append([]byte(tt.body+"\n/* "), append(makeHighEntropyContent(t, 4096), " */"...)...)
			writeYARATarget(t, path, data)
			matches, err := yara.ScanBytesChecked(scanner, path, data)
			if err != nil {
				t.Fatal(err)
			}
			accepted, acts := 0, false
			for _, m := range matches {
				if yaraRuleMayAct(m) {
					accepted++
					acts = acts || testYARAFinding(t, m, path, data, hashBytes(data)).RuleMayQuarantine
				}
			}
			if accepted == 0 {
				t.Fatal("need a match of an accepted rule")
			}
			if acts != tt.want {
				t.Fatalf("may act = %v, want %v", acts, tt.want)
			}
		})
	}
}

// One half of a joined sample can stop inside a PHP string. Either read the
// entire literal expression or leave it out, including parenthesized parts.
func appendYARASample(b *strings.Builder, expr ast.Expr) bool {
	switch x := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			text, err := strconv.Unquote(x.Value)
			b.WriteString(text)
			return err == nil
		}
	case *ast.BinaryExpr:
		return x.Op == token.ADD && appendYARASample(b, x.X) && appendYARASample(b, x.Y)
	}
	return false
}

func collectYARARuleSamples(tree ast.Node, samples map[string]bool) {
	ast.Inspect(tree, func(n ast.Node) bool {
		var b strings.Builder
		switch x := n.(type) {
		case *ast.BinaryExpr:
			if x.Op != token.ADD {
				return true
			}
			if !appendYARASample(&b, x) {
				return false
			}
		case *ast.BasicLit:
			if !appendYARASample(&b, x) {
				return false
			}
		default:
			return true
		}
		if text := b.String(); strings.Contains(text, "<?") {
			samples[text] = true
		}
		return false
	})
}

func TestYARARuleSamplesKeepCompleteExpressions(t *testing.T) {
	tree, err := parser.ParseFile(token.NewFileSet(), "samples.go", `package examples
var a = []byte("<?php " + ("echo " + "1;"))
var b = ("<?php echo '") + dynamic + "';"
var c = []byte("<?php echo 2;")
var d = text == "<?php echo 3;"
`, 0)
	if err != nil {
		t.Fatal(err)
	}
	samples := map[string]bool{}
	collectYARARuleSamples(tree, samples)
	if len(samples) != 3 || !samples["<?php echo 1;"] || !samples["<?php echo 2;"] || !samples["<?php echo 3;"] {
		t.Fatalf("want just the three complete samples, got %v", samples)
	}
}

// TestYARAEvidenceOnRuleSamples states how many of the PHP samples in the rule
// tests carry evidence. Samples are short, so varied text in a comment takes
// them over the content check, which is not what this measures.
func TestYARAEvidenceOnRuleSamples(t *testing.T) {
	scanner, _ := shippedRules(t)
	files, err := filepath.Glob("../yara/*_test.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no rule tests: %v", err)
	}
	samples := map[string]bool{}
	for _, file := range files {
		tree, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		collectYARARuleSamples(tree, samples)
	}
	for _, payload := range []string{"eval(base64_decode('%s'));", "eval(gzinflate(base64_decode('%s')));", "EVAL(BASE64_DECODE(\"%s\"));"} {
		samples["<?php /* Plugin Name: Cache Helper */ "+strings.Replace(payload, "%s", strings.Repeat("QUJD", 80), 1)] = true
	}
	matched, before, now := 0, 0, 0
	for sample := range samples {
		data := append([]byte(sample+"\n/* "), append(makeHighEntropyContent(t, max(4096, 8*len(sample))), " */"...)...)
		matches, err := yara.ScanBytesChecked(scanner, "sample.php", data)
		if err != nil {
			t.Fatal(err)
		}
		// The evidence CSM asked for before it followed request values.
		code, structure := yaraExecutableCode(string(data))
		direct := !PHPTerminatesImmediately(data) && yaraPlainPHP(string(data)) && (yaraSinkInCode(structure, yaraRequestSink) ||
			yaraSinkInCode(structure, yaraPackedSink) || yaraDirectEvidence(code, structure))
		evidence := NewYARAEvidence(scanner)
		for _, m := range matches {
			if !yaraRuleMayAct(m) {
				continue
			}
			matched++
			supported := evidence.supports("sample.php", data, int64(len(data)), m.RuleName)
			if direct {
				before++
				if !supported {
					t.Errorf("%s lost the evidence for %q", m.RuleName, sample)
				}
			}
			if supported {
				now++
			}
		}
	}
	t.Logf("rule samples: %d matches of accepted rules, %d with evidence before, %d now", matched, before, now)
	if before == 0 || now <= before {
		t.Errorf("%d matches with evidence, want more than the earlier %d", now, before)
	}
}
