//go:build yara

package checks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"smarty/smarty-4.5.4/libs/sysplugins/smarty_template_compiled.php",
	"woocommerce/woocommerce/src/Internal/ReceiptRendering/ReceiptRenderingEngine.php",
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
// and applies the proposed reporting to it, before any official-file filter.
// The expectations are exact in both directions.
func TestPHPTaintLibraryCorpus(t *testing.T) {
	root, err := corpusgate.Root("PHPTAINT_LIBRARIES")
	if err != nil {
		t.Fatal(err)
	}
	if root == "" {
		t.Skip("PHPTAINT_LIBRARIES not set")
	}
	scanner, digest := shippedRules(t)
	report := libraryReport{Rules: scanner.RuleCount(), RuleDigest: digest, Libraries: map[string]*libraryResult{}}
	releases, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range releases {
		report.Libraries[r.Name()] = &libraryResult{Statuses: map[string]int{}, PrecisionLoss: map[string]int{}, Low: map[string][]string{}, Gaps: map[string]string{}}
	}

	low, warned, gaps := []string{}, []string{}, map[string]string{}
	var mu sync.Mutex
	paths := make(chan string)
	var workers sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), 4) {
		workers.Go(func() {
			for path := range paths {
				rel, err := filepath.Rel(root, path)
				if err != nil {
					t.Error(err)
					continue
				}
				data, taint, err := analyzeLibraryFile(path)
				if err != nil {
					t.Error(err)
					continue
				}
				judge := func() phpTaintJudgment { return judgePHPTaintWithYARA(scanner, path, data, 16<<20) }
				withRules, without := decidePHPTaint(taint, judge), decidePHPTaint(taint, noYARA)

				mu.Lock()
				library := report.Libraries[strings.Split(filepath.ToSlash(rel), "/")[0]]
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
					warned = append(warned, rel)
				}
				mu.Unlock()
			}
		})
	}
	walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			paths <- path
		}
		return err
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

// analyzeLibraryFile does not read a file the analyzer would refuse for its size.
func analyzeLibraryFile(path string) ([]byte, phptaint.Report, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, phptaint.Report{}, err
	}
	if info.Size() > phptaint.MaxSourceBytes {
		return nil, phptaint.Report{Status: phptaint.StatusOversize}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, phptaint.Report{}, err
	}
	return data, phptaint.Analyze(context.Background(), data), nil
}

// The known cost of the proposed reporting: with the shipped rules loaded, a
// dropper whose address the analyzer cannot read is only reported when it
// fetches directly inside eval. A change here changes what part of a real
// attack goes unreported.
func TestPHPTaintUnresolvedShapesWithShippedRules(t *testing.T) {
	scanner, _ := shippedRules(t)
	for _, flow := range taintFlows {
		for _, s := range unresolvedShapes {
			src := shapeSource(flow.source, s)
			got := decidePHPTaint(phptaint.Analyze(context.Background(), src), func() phpTaintJudgment {
				return judgePHPTaintWithYARA(scanner, "a.php", src, 16<<20)
			})
			if want := flow.name == "inside eval"; got.reported != want || got.unjudged != "" {
				t.Errorf("%s, %s: got %+v, want reported=%t", s.name, flow.name, got, want)
			}
		}
	}
}
