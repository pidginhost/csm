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

func TestPharShowsPackedCodeOfUnusualArchives(t *testing.T) {
	s := loadRepoYaraScanner(t)
	for name, data := range phartest.Opened() {
		matches, err := ScanBytesChecked(s, "x.phar", data)
		if err != nil {
			t.Fatal(err)
		}
		if m, hit := matchOf(matches, socksRule); !hit || m.Part != `member "b.txt"` {
			t.Errorf("%s: match %v in part %q", name, hit, m.Part)
		}
	}
}

func TestPharMappedPageShowsBothMatches(t *testing.T) {
	s := loadRepoYaraScanner(t)
	const proxy = phartest.ProxyHead + phartest.ProxyTail
	packed := phartest.Archive{Members: []phartest.Member{{Name: "b.txt", Data: proxy, Gzip: true}}}.Bytes()
	for part, data := range map[string][]byte{`member "b.txt"`: packed, "": phartest.Vendored(false)} {
		matches, err := ScanSnapshotChecked(s, "page.html", ".php", data, int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if m, hit := matchOf(matches, socksRule); !hit || m.Part != part {
			t.Errorf("match %v in part %q, want part %q", hit, m.Part, part)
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

func TestPharCompiledRulesKeepFirstMember(t *testing.T) {
	rules, err := CompileIsolatedSources([]Source{{Name: "test.yar", Text: []byte(`rule one { strings: $text = "first phrase" condition: $text }
rule two { strings: $text = "second phrase" condition: $text }`)}})
	if err != nil {
		t.Fatal(err)
	}
	defer rules.Destroy()
	ps, ok := any(rules).(PharScanner)
	if !ok {
		t.Fatal("compiled rules lack an archive scanner")
	}
	data := phartest.Archive{Members: []phartest.Member{
		{Name: "first", Data: "first phrase", Gzip: true},
		{Name: "second", Data: "second phrase"},
	}}.Bytes()
	hits, err := ps.ScanPharChecked(data, true)
	if err != nil || len(hits) != 2 || hits[0].RuleName != "one" || hits[0].Part != `member "first"` || hits[1].RuleName != "two" || hits[1].Part != `member "second"` {
		t.Fatalf("matches %+v, %v", hits, err)
	}
}
