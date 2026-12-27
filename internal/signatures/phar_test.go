package signatures

import (
	"testing"

	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/phar/phartest"
)

const socksRule = "network_socks_proxy"

type inProcessSplitter struct{}

func (inProcessSplitter) SplitPhar(data []byte) ([]phar.Part, bool) { return phar.Split(data) }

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
