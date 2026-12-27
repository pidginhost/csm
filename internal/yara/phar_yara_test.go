//go:build yara

package yara

import (
	"testing"

	"github.com/pidginhost/csm/internal/phar/phartest"
)

const socksRule = "network_socks_proxy"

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
	s := loadRepoYaraScanner(t)
	flat, err := s.ScanBytesChecked(phartest.Vendored(false))
	if err != nil {
		t.Fatal(err)
	}
	if _, hit := matchOf(flat, socksRule); !hit {
		t.Fatal("the archive does not match as one piece, so this proves nothing")
	}
	for _, gzip := range []bool{false, true} {
		matches, err := ScanBytesChecked(s, "vendor/bin/tool.phar", phartest.Vendored(gzip))
		if err != nil {
			t.Fatal(err)
		}
		if len(matches) != 0 {
			t.Errorf("gzip=%v: a tool with two unrelated libraries matched %+v", gzip, matches)
		}
	}
}

func TestPharSingleFileProxyStillMatches(t *testing.T) {
	matches, err := ScanBytesChecked(loadRepoYaraScanner(t), "proxy.php", []byte(phartest.ProxyHead+phartest.ProxyTail))
	if err != nil {
		t.Fatal(err)
	}
	if m, hit := matchOf(matches, socksRule); !hit || m.Part != "" {
		t.Fatalf("matches = %+v", matches)
	}
}

func TestPharHidesNoCode(t *testing.T) {
	s := loadRepoYaraScanner(t)
	archives, parts := phartest.Hidden()
	for name, data := range archives {
		for _, file := range []string{"tool.phar", "x.php"} {
			matches, err := ScanBytesChecked(s, file, data)
			if err != nil {
				t.Fatal(err)
			}
			if m, hit := matchOf(matches, socksRule); !hit || m.Part != parts[name] {
				t.Errorf("%s as %s: match %v in part %q, want part %q", name, file, hit, m.Part, parts[name])
			}
		}
	}
}

// A browser shows the members of an archive named as a page as one page.
func TestPharUnderAnotherNameIsOnePiece(t *testing.T) {
	s := loadRepoYaraScanner(t)
	for _, file := range []string{"x.html", "x.gif", "x"} {
		matches, err := ScanBytesChecked(s, file, phartest.Vendored(false))
		if err != nil {
			t.Fatal(err)
		}
		if _, hit := matchOf(matches, socksRule); !hit {
			t.Errorf("%s was split", file)
		}
	}
}
