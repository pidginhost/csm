//go:build yara

package checks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/corpusgate"
	"github.com/pidginhost/csm/internal/phptaint"
	"github.com/pidginhost/csm/internal/yara"
)

// libraryLowPaths are the library files with a fetch whose path the analyzer
// cannot read. Each one evaluates a file of its own. A path that appears or
// disappears is a change in grading and needs a reason, not a new line here.
var libraryLowPaths = []string{
	"codeigniter/CodeIgniter-3.1.13/system/core/Loader.php",
	"elfinder/elFinder-2.1.65/php/elFinderVolumeGoogleDrive.class.php",
	"gax-php/gax-php-1.34.1/src/GapicClientTrait.php",
	"opencart/opencart-4.0.2.3/upload/system/library/template/template.php",
	"prestashop/PrestaShop-8.1.7/classes/module/Module.php",
	"smarty/smarty-4.5.4/libs/sysplugins/smarty_internal_cacheresource_file.php",
	// Cuts a template function out of its own compiled file with preg_match.
	"smarty/smarty-4.5.4/libs/sysplugins/smarty_internal_runtime_tplfunction.php",
	"smarty/smarty-4.5.4/libs/sysplugins/smarty_template_compiled.php",
	"woocommerce/woocommerce/src/Internal/ReceiptRendering/ReceiptRenderingEngine.php",
	"wp-cli/wp-cli-2.11.0/php/WP_CLI/Runner.php",
}

// libraryGaps are the files the analyzer cannot finish, by status.
var libraryGaps = map[string]string{
	"opencart/opencart-4.0.2.3/upload/system/storage/vendor/guzzlehttp/guzzle/UPGRADING.md": "partial_parse",
	"phpbb/phpbb-release-3.3.12/build/build.xml":                                            "partial_parse",
	"phpbb/phpbb-release-3.3.12/composer.phar":                                              "oversize",
	"phpbb/phpbb-release-3.3.12/doctum.phar":                                                "oversize",
	"phpxmlrpc2/phpxmlrpc-2.2.2/doc/xmlrpc_php.xml":                                         "partial_parse",
	"phpxmlrpc3/phpxmlrpc-3.0.1/doc/xmlrpc_php.xml":                                         "partial_parse",
	"prestashop/PrestaShop-8.1.7/tests/Resources/translations/default/messages.xlf":         "partial_parse",
	"prestashop/PrestaShop-8.1.7/tests/Resources/translations/fr-FR/messages.fr-FR.xlf":     "partial_parse",
	"prestashop/PrestaShop-8.1.7/tests/UI/utils/files.ts":                                   "partial_parse",
	"prestashop/PrestaShop-8.1.7/translations/default/AdminAdvparametersNotification.xlf":   "partial_parse",
	"prestashop/PrestaShop-8.1.7/translations/default/Install.xlf":                          "partial_parse",
	"updraftplus/updraftplus/backup.php":                                                    "partial_parse",
	"updraftplus/updraftplus/vendor/guzzlehttp/guzzle/UPGRADING.md":                         "partial_parse",
	// Text files that quote PHP tags and name file(), so they are parsed too.
	"smarty/smarty-4.5.4/CHANGELOG.md":                "partial_parse",
	"wp-cli/wp-cli-2.11.0/features/context.feature":   "partial_parse",
	"wp-cli/wp-cli-2.11.0/features/framework.feature": "partial_parse",
}

type libraryResult struct {
	Files         int                 `json:"files"`
	Oversize      int                 `json:"oversize"`
	Statuses      map[string]int      `json:"statuses"`
	PrecisionLoss map[string]int      `json:"precision_loss,omitempty"`
	Low           map[string][]string `json:"low,omitempty"` // path to the rules that corroborate it
	Gaps          map[string]string   `json:"gaps,omitempty"`
}

type libraryReport struct {
	Rules      int                       `json:"rules"`
	RuleDigest string                    `json:"rule_digest"`
	Libraries  map[string]*libraryResult `json:"libraries"`
}

// Compare successful reads per release. Missing files need not have any
// flows or gaps, so checking those two lists alone cannot detect them.
func (r libraryReport) checkInventory(sources []corpusgate.Source) error {
	for _, source := range sources {
		result := r.Libraries[source.ID]
		if result == nil {
			return fmt.Errorf("missing library %s", source.ID)
		}
		if result.Files != source.Files {
			return fmt.Errorf("%s: read %d files, want %d", source.ID, result.Files, source.Files)
		}
	}
	if len(r.Libraries) != len(sources) {
		return fmt.Errorf("found %d releases, want %d", len(r.Libraries), len(sources))
	}
	return nil
}

func shippedRules(t *testing.T) (*yara.Scanner, string) {
	t.Helper()
	dir := filepath.Join("..", "..", "configs")
	scanner, err := yara.NewScanner(dir)
	if err != nil {
		t.Fatal(err)
	}
	sources, _, err := yara.ReadSources(dir, nil)
	if err != nil || scanner.RuleCount() == 0 {
		t.Fatalf("rules=%d err=%v", scanner.RuleCount(), err)
	}
	h := sha256.New()
	for _, s := range sources {
		h.Write(s.Text)
	}
	return scanner, hex.EncodeToString(h.Sum(nil))
}

// TestPHPTaintLibraryCorpus grades every file of the pinned library releases
// and applies the reporting decision to it, before any official-file filter.
// The expectations are exact in both directions.
func TestPHPTaintLibraryCorpus(t *testing.T) {
	root, err := corpusgate.Root("PHPTAINT_LIBRARIES")
	if err != nil {
		t.Fatal(err)
	}
	if root == "" {
		t.Skip("PHPTAINT_LIBRARIES not set")
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "scripts", "clean-corpus", "libraries.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest corpusgate.LibraryManifest
	if err = json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	if err = manifest.Validate(); err != nil {
		t.Fatal(err)
	}
	tree, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tree.Close() }()
	scanner, digest := shippedRules(t)
	report := libraryReport{Rules: scanner.RuleCount(), RuleDigest: digest, Libraries: map[string]*libraryResult{}}
	releases, err := fs.ReadDir(tree.FS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range releases {
		if !r.IsDir() {
			t.Fatalf("%s: expected a release directory", r.Name())
		}
		report.Libraries[r.Name()] = &libraryResult{Statuses: map[string]int{}, PrecisionLoss: map[string]int{}, Low: map[string][]string{}, Gaps: map[string]string{}}
	}

	low, warned, gaps := []string{}, []string{}, map[string]string{}
	var mu sync.Mutex
	paths := make(chan string)
	var workers sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), 4) {
		workers.Go(func() {
			for rel := range paths {
				id, _, _ := strings.Cut(rel, "/")
				library := report.Libraries[id]
				if library == nil {
					t.Errorf("%s: release appeared during scan", rel)
					continue
				}
				data, taint, err := analyzeLibraryFile(tree, rel)
				if err != nil {
					t.Error(err)
					continue
				}
				scan := &yaraSnapshot{backend: scanner, path: rel, data: data, maxBytes: 16 << 20}
				withRules, without := decidePHPTaint(taint, func() phpTaintJudgment { return scan.judge(context.Background()) }), decidePHPTaint(taint, noYARA)

				mu.Lock()
				library.Files++
				library.Statuses[taint.Status.String()]++
				for _, loss := range taint.PrecisionLoss {
					library.PrecisionLoss[loss]++
				}
				switch {
				case withRules.gap:
					gaps[rel], library.Gaps[rel] = taint.Status.String(), taint.Status.String()
					if taint.Status == phptaint.StatusOversize {
						library.Oversize++
					}
				case len(taint.Results) > 0 && phpTaintSeverity(taint.Results) == alert.Warning:
					low = append(low, rel)
					library.Low[rel] = withRules.rules
				case len(taint.Results) > 0:
					t.Errorf("%s: graded %s", rel, phpTaintSeverity(taint.Results))
				}
				if withRules.reported {
					t.Errorf("%s: reported with the shipped rules: %+v", rel, withRules)
				}
				if without.reported {
					if without.severity != alert.Warning || without.unjudged == "" {
						t.Errorf("%s: expected an unjudged Warning without YARA, got %+v", rel, without)
					}
					warned = append(warned, rel)
				}
				mu.Unlock()
			}
		})
	}
	walkErr := fs.WalkDir(tree.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s: unexpected non-regular file", path)
		}
		paths <- path
		return nil
	})
	close(paths)
	workers.Wait()

	if dir := os.Getenv("CSM_CORPUS_REPORT_DIR"); dir != "" {
		if err := corpusgate.WriteJSON(filepath.Join(dir, "phptaint-libraries.json"), report); err != nil {
			t.Fatal(err)
		}
	} else if os.Getenv("CSM_CORPUS_REQUIRED") == "1" {
		t.Fatal("CSM_CORPUS_REPORT_DIR is required")
	}
	if walkErr != nil {
		t.Fatal(walkErr)
	}
	if err := report.checkInventory(manifest.Sources); err != nil {
		t.Error(err)
	}
	slices.Sort(low)
	slices.Sort(warned)
	if !slices.Equal(low, libraryLowPaths) {
		t.Errorf("Low files = %q, want %q", low, libraryLowPaths)
	}
	if !slices.Equal(warned, libraryLowPaths) {
		t.Errorf("without YARA the reported files = %q, want %q", warned, libraryLowPaths)
	}
	if !maps.Equal(gaps, libraryGaps) {
		t.Errorf("gaps = %v, want %v", gaps, libraryGaps)
	}
	for name, library := range report.Libraries {
		t.Logf("%s: %+v", name, *library)
		if library.Statuses[phptaint.StatusAnalyzed.String()] == 0 {
			t.Errorf("%s: no file was analyzed, so it proves nothing", name)
		}
	}
}

// Read one byte past the limit so even oversize gaps require a readable file.
func analyzeLibraryFile(tree *os.Root, path string) ([]byte, phptaint.Report, error) {
	f, err := tree.Open(path)
	if err != nil {
		return nil, phptaint.Report{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, phptaint.MaxSourceBytes+1))
	if err != nil {
		return nil, phptaint.Report{}, err
	}
	return data, phptaint.Analyze(context.Background(), data), nil
}

// The known cost of the reporting decision: with the shipped rules loaded, a
// dropper whose address the analyzer cannot read is only reported when it
// fetches directly inside eval. A change here changes what part of a real
// attack goes unreported.
func TestPHPTaintUnresolvedShapesWithShippedRules(t *testing.T) {
	scanner, _ := shippedRules(t)
	for _, flow := range taintFlows {
		for _, s := range unresolvedShapes {
			src := shapeSource(flow.source, s)
			taint := phptaint.Analyze(context.Background(), src)
			judged := false
			got := decidePHPTaint(taint, func() phpTaintJudgment {
				judged = true
				return (&yaraSnapshot{backend: scanner, path: "a.php", data: src, maxBytes: 16 << 20}).judge(context.Background())
			})
			want := flow.name == "inside eval"
			if !judged || got.gap || got.unjudged != "" || got.reported != want ||
				(len(got.rules) > 0) != want || (want && got.severity != alert.High) {
				t.Errorf("%s, %s: status=%s judged=%t got %+v, want reported=%t", s.name, flow.name, taint.Status, judged, got, want)
			}
		}
	}
}

func TestPHPTaintLibraryInventory(t *testing.T) {
	sources := []corpusgate.Source{{ID: "one", Files: 2}, {ID: "two", Files: 3}}
	for _, tc := range []struct {
		name    string
		files   map[string]int
		wantErr bool
	}{
		{"complete", map[string]int{"one": 2, "two": 3}, false},
		{"missing release", map[string]int{"one": 2}, true},
		{"empty release", map[string]int{"one": 2, "two": 0}, true},
		{"missing input", map[string]int{"one": 2, "two": 2}, true},
		{"wrong release", map[string]int{"one": 2, "other": 3}, true},
		{"extra release", map[string]int{"one": 2, "two": 3, "other": 1}, true},
		{"same total", map[string]int{"one": 3, "two": 2}, true},
	} {
		report := libraryReport{Libraries: map[string]*libraryResult{}}
		for id, files := range tc.files {
			report.Libraries[id] = &libraryResult{Files: files}
		}
		if err := report.checkInventory(sources); (err != nil) != tc.wantErr {
			t.Errorf("%s: checkInventory error = %v, want error %t", tc.name, err, tc.wantErr)
		}
	}
}
