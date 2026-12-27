//go:build yara

package checks

import (
	"io/fs"
	"os"
	"path/filepath"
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
				for _, m := range matches {
					f := scheduledYARAFinding(m, path, window, hashBytes(data))
					if f.RuleMayQuarantine {
						BindYARAResponse(&f, info, window)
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
