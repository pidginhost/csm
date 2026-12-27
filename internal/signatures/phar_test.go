package signatures

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/phar/phartest"
)

const socksRule = "network_socks_proxy"

type inProcessSplitter struct{}

func (inProcessSplitter) SplitPhar(data []byte) ([]phar.Part, bool) {
	return phar.Split(data, 256<<10) // As the parse worker does.
}

func useSplitter(t *testing.T) {
	t.Helper()
	SetPharSplitter(inProcessSplitter{})
	t.Cleanup(func() { SetPharSplitter(nil) })
}

func matchOf(matches []Match, rule string) (Match, bool) {
	for _, m := range matches {
		if m.RuleName == rule {
			return m, true
		}
	}
	return Match{}, false
}

// Two libraries in one archive are two files.
func TestPharBundledLibrariesAreJudgedAlone(t *testing.T) {
	s := loadRepoScanner(t)
	if _, hit := matchOf(s.ScanContent(phartest.Vendored(false), ".php"), socksRule); !hit {
		t.Fatal("without a splitter the archive has to match as one piece")
	}
	useSplitter(t)
	for _, gzip := range []bool{false, true} {
		if matches := s.ScanContent(phartest.Vendored(gzip), ".php"); len(matches) != 0 {
			t.Errorf("gzip=%v: a tool with two unrelated libraries matched %+v", gzip, matches)
		}
	}
	if m, hit := matchOf(s.ScanContent([]byte(phartest.ProxyHead+phartest.ProxyTail), ".php"), socksRule); !hit || m.Part != "" {
		t.Error("a proxy in one file no longer matches")
	}
}

func TestPharHidesNoCode(t *testing.T) {
	s := loadRepoScanner(t)
	useSplitter(t)
	archives, parts := phartest.Hidden()
	for name, data := range archives {
		if m, hit := matchOf(s.ScanContent(data, ".php"), socksRule); !hit || m.Part != parts[name] {
			t.Errorf("%s: match %v in part %q, want part %q", name, hit, m.Part, parts[name])
		}
	}
}

// Realtime hands over the start of a file. Its list may name members that were
// not read, so nothing proves what the read ones are.
func TestPharPrefixIsOnePiece(t *testing.T) {
	s := loadRepoScanner(t)
	useSplitter(t)
	data := phartest.Vendored(false)
	if _, hit := matchOf(s.ScanContentWithSize(data, ".php", int64(len(data))+1), socksRule); !hit {
		t.Error("the start of a larger file was split")
	}
	if _, hit := matchOf(s.ScanContent(data[:len(data)-1], ".php"), socksRule); !hit {
		t.Error("a truncated archive was split")
	}
}

// A size limit in a rule counts for the member, as it would for a file.
func TestPharMemberMeetsRuleSizeLimit(t *testing.T) {
	useSplitter(t)
	s := &Scanner{rules: []Rule{{Name: "small", Patterns: []string{"needle"}, MinMatch: 1, MaxFileBytes: 100}}}
	data := phartest.Archive{Members: []phartest.Member{{Name: "big", Data: string(make([]byte, 200))}, {Name: "b", Data: "needle"}}}.Bytes()
	if matches := s.ScanContent(data, ".php"); len(matches) != 1 || matches[0].Part != `member "b"` {
		t.Fatalf("matches = %+v", matches)
	}
}

func TestPharAppliesArchivePHPAndMemberTypes(t *testing.T) {
	useSplitter(t)
	var rules []Rule
	for _, ext := range []string{".php", ".phar", ".js"} {
		rules = append(rules, Rule{Name: ext, FileTypes: []string{ext}, Patterns: []string{"needle"}, MinMatch: 1, MaxFileBytes: 6})
	}
	s := &Scanner{rules: rules}
	data := phartest.Archive{Members: []phartest.Member{{Name: "lib/main.JS", Data: "needle", Gzip: true}}}.Bytes()
	hits := s.ScanContent(data, ".phar")
	for _, rule := range rules {
		if m, ok := matchOf(hits, rule.Name); !ok || m.Part != `member "lib/main.JS"` {
			t.Errorf("%s missing or misattributed in %+v", rule.Name, hits)
		}
	}
}

func TestPharMappedPageIsScannedBothWays(t *testing.T) {
	useSplitter(t)
	s := &Scanner{rules: []Rule{{Name: "both", Patterns: []string{"first-item", "last-item"}, MinMatch: 2}}}
	a := phartest.Archive{Members: []phartest.Member{
		{Name: "first.txt", Data: "first-item"}, {Name: "last.txt", Data: "last-item"},
	}}
	if m := s.ScanContent(a.Bytes(), ".php"); len(m) != 0 {
		t.Errorf("strings of two members add up to %+v", m)
	}
	// PHP runs such a page and a browser shows it as one.
	packed := phartest.Archive{Members: []phartest.Member{{Name: "b.txt", Data: "first-item last-item", Gzip: true}}}.Bytes()
	for _, types := range [][2]string{{".php", ".html"}, {".html", ".phar"}} {
		scan := func(data []byte) []Match {
			return s.ScanContentWithSize(data, types[0], int64(len(data)), types[1])
		}
		if m := scan(a.Bytes()); len(m) != 1 || m[0].Part != "" {
			t.Errorf("%v: mapped page match = %+v", types, m)
		}
		if m := scan(packed); len(m) != 1 || m[0].Part != `member "b.txt"` {
			t.Errorf("%v: packed member of a mapped page = %+v", types, m)
		}
	}
}

func TestPharShowsPackedCodeOfUnusualArchives(t *testing.T) {
	s := loadRepoScanner(t)
	useSplitter(t)
	for name, data := range phartest.Opened() {
		m, hit := matchOf(s.ScanContent(data, ".php"), socksRule)
		if !hit || m.Part != `member "b.txt"` {
			t.Errorf("%s: match %v in part %q", name, hit, m.Part)
		}
	}
}

// A fixed budget would judge a large tool as one piece again.
func TestPharBudgetGrowsWithTheArchive(t *testing.T) {
	if small, large := phar.ScanBudget(32<<10), phar.ScanBudget(20<<20); small > 3*time.Second || large < time.Minute {
		t.Errorf("budgets %v and %v", small, large)
	}
}

func TestPharPreservesDistinctRulesWithSameName(t *testing.T) {
	useSplitter(t)
	s := &Scanner{rules: []Rule{
		{Name: "test", Severity: "high", Patterns: []string{"alpha"}, MinMatch: 1},
		{Name: "test", Severity: "critical", Patterns: []string{"beta"}, MinMatch: 1},
	}}
	data := phartest.Archive{Members: []phartest.Member{{Name: "one", Data: "alpha"}, {Name: "two", Data: "beta"}}}.Bytes()
	got := s.ScanContent(data, ".php")
	if len(got) != 2 || got[0].Part != `member "one"` || got[1].Part != `member "two"` || got[1].Severity != "critical" {
		t.Fatalf("matches = %+v", got)
	}
}

func TestPharSplitterInvalidatesCachedScans(t *testing.T) {
	before := CacheGeneration()
	useSplitter(t)
	if CacheGeneration() == before {
		t.Fatal("installing the splitter kept old verdicts")
	}
}

func TestPharUsesEffectiveAndOriginalTypes(t *testing.T) {
	useSplitter(t)
	s := &Scanner{rules: []Rule{{Name: "js", FileTypes: []string{".js"}, Patterns: []string{"needle"}, MinMatch: 1}}}
	data := phartest.Archive{Members: []phartest.Member{{Name: "lib.js", Data: "needle", Gzip: true}}}.Bytes()
	if m := s.ScanContentWithSize(data, ".php", int64(len(data)), ".phar"); len(m) != 1 || m[0].Part != `member "lib.js"` {
		t.Fatalf("matched %+v", m)
	}
}
