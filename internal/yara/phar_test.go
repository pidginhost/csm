package yara

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/phar/phartest"
)

// joined matches when data holds both halves of the test proxy.
func joined(data []byte) ([]Match, error) {
	if bytes.Contains(data, []byte(phartest.ProxyTail)) && bytes.Contains(data, []byte("socket_create")) {
		return []Match{{RuleName: "joined"}}, nil
	}
	return nil, nil
}

func TestScanPharFallsBackToOnePieceWhenOutOfTime(t *testing.T) {
	data := phartest.Vendored(false)
	if m, err := ScanPhar(data, false, joined); err != nil || len(m) != 0 {
		t.Fatalf("split scan = %+v, %v", m, err)
	}
	defer func(d time.Duration) { pharScanBudget = d }(pharScanBudget)
	pharScanBudget = -time.Second
	if m, err := ScanPhar(data, false, joined); err != nil || len(m) != 1 || m[0].Part != "" {
		t.Fatalf("scan without time left = %+v, %v; want one match in the whole file", m, err)
	}
}

// A part that was not scanned must not read as clean.
func TestScanPharReportsAFailedPart(t *testing.T) {
	down := errors.New("engine failed")
	calls := 0
	_, err := ScanPhar(phartest.Vendored(false), false, func([]byte) ([]Match, error) {
		if calls++; calls == 3 {
			return nil, down
		}
		return nil, nil
	})
	if !errors.Is(err, down) {
		t.Fatalf("err = %v", err)
	}
}

func TestScanPharNamesTheFirstPartOnce(t *testing.T) {
	m, err := ScanPhar(phartest.Vendored(false), false, func(data []byte) ([]Match, error) {
		if bytes.Contains(data, []byte("socket_write")) {
			return []Match{{RuleName: "write"}}, nil
		}
		return nil, nil
	})
	if err != nil || len(m) != 1 || m[0].Part != `member "vendor/a/Socks.php"` {
		t.Fatalf("matches = %+v, %v", m, err)
	}
}

type pharBackend struct {
	bytesBackend
	calls []string
	whole []bool
}

func (b *pharBackend) ScanBytesChecked([]byte) ([]Match, error) {
	b.calls = append(b.calls, "bytes")
	return nil, nil
}

func (b *pharBackend) ScanFDChecked(*os.File, int64) ([]Match, error) {
	b.calls = append(b.calls, "fd")
	return nil, nil
}

func (b *pharBackend) ScanPharChecked(_ []byte, whole bool) ([]Match, error) {
	b.whole = append(b.whole, whole)
	b.calls = append(b.calls, "phar bytes")
	return nil, nil
}

func (b *pharBackend) ScanPharFDChecked(*os.File, int64) ([]Match, error) {
	b.calls = append(b.calls, "phar fd")
	return nil, nil
}

func TestOnlyNamesThatPHPRunsAreScannedAsArchives(t *testing.T) {
	b := &pharBackend{}
	data := phartest.Vendored(false)
	for _, name := range []string{"a.phar", "a.php", "a.html", ""} {
		if _, err := ScanBytesChecked(b, name, data); err != nil {
			t.Fatal(err)
		}
		if _, err := ScanFileDescriptorChecked(b, name, fdPayload(t, string(data)), int64(len(data))); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"phar bytes", "phar fd", "phar bytes", "phar fd", "bytes", "fd", "bytes", "fd"}
	if !slices.Equal(b.calls, want) {
		t.Fatalf("calls = %q, want %q", b.calls, want)
	}
}

func TestPharWholeFileConditions(t *testing.T) {
	for name, tc := range map[string]struct {
		data  []byte
		whole bool
		want  int
	}{
		"bundle":        {phartest.Vendored(false), false, 0},
		"mapped page":   {phartest.Vendored(false), true, 1},
		"damaged":       {append(phartest.Vendored(false), 'x'), false, 1},
		"other members": {phartest.Archive{Members: []phartest.Member{{Name: "a", Data: "one"}, {Name: "b", Data: "two"}}}.Bytes(), false, 0},
	} {
		hits, err := ScanPhar(tc.data, tc.whole, func(b []byte) ([]Match, error) {
			if len(b) == len(tc.data) && bytes.HasPrefix(b, []byte("<?php")) {
				return []Match{{RuleName: "archive"}}, nil
			}
			return nil, nil
		})
		if err != nil || len(hits) != tc.want || tc.want > 0 && hits[0].Part != "" {
			t.Errorf("%s: whole-file rule = %+v, %v, want %d", name, hits, err, tc.want)
		}
	}
}

func TestPharDescriptorPrefixUsesOrdinaryScan(t *testing.T) {
	b := &pharBackend{}
	data := phartest.Vendored(false)
	if _, err := ScanFileDescriptorChecked(b, "a.php", fdPayload(t, string(data)+"more"), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(b.calls, []string{"fd"}) {
		t.Fatalf("prefix dispatch = %v", b.calls)
	}
}

func TestPharBoundsRulePasses(t *testing.T) {
	for _, tc := range []struct {
		members, calls int
		whole          bool
	}{
		{1000, 1000 + 3, false}, // A real tool, judged file by file.
		{phar.MaxMembers + 1, phar.MaxMembers + 2 + 1, true},
	} {
		var a phartest.Archive
		for i := range tc.members {
			a.Members = append(a.Members, phartest.Member{Name: strconv.Itoa(i), Data: "one"})
		}
		data := a.Bytes()
		calls, whole := 0, false
		_, err := ScanPhar(data, false, func(b []byte) ([]Match, error) {
			calls++
			whole = whole || len(b) == len(data)
			return nil, nil
		})
		if err != nil || calls != tc.calls || whole != tc.whole {
			t.Errorf("%d members: calls=%d, whole=%v, err=%v", tc.members, calls, whole, err)
		}
	}
}

func TestPharSnapshotAndAttachmentNames(t *testing.T) {
	b := &pharBackend{}
	data := phartest.Vendored(false)
	tool := append([]byte("#!/usr/bin/env php\n"), data...)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"tool.phar", data}, {"tool", tool},
	} {
		if _, err := ScanSnapshotChecked(b, tc.name, ".php", tc.data, int64(len(tc.data))); err != nil {
			t.Fatal(err)
		}
		if _, err := ScanFileDescriptorChecked(b, tc.name, fdPayload(t, string(tc.data)), int64(len(tc.data))); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(b.calls, []string{"phar bytes", "phar fd", "phar bytes", "phar fd"}) || slices.Contains(b.whole, true) {
		t.Errorf("dispatch = %v, whole = %v", b.calls, b.whole)
	}
}

// PHP runs such a page and a browser shows it, so it is judged both ways.
func TestPharMappedPageIsScannedBothWays(t *testing.T) {
	data := phartest.Vendored(true)
	for _, tc := range []struct {
		path, ext string
		extra     int64
		calls     []string
	}{
		{"page.html", ".php", 0, []string{"phar bytes"}},
		{"tool.phar", ".html", 0, []string{"phar bytes"}},
		{"page.html", ".php", 1, []string{"bytes"}},
		{"page.html", ".html", 0, []string{"bytes"}},
	} {
		b := &pharBackend{}
		if _, err := ScanSnapshotChecked(b, tc.path, tc.ext, data, int64(len(data))+tc.extra); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(b.calls, tc.calls) || slices.Contains(b.whole, false) {
			t.Errorf("%s as %s: dispatch = %v, whole = %v", tc.path, tc.ext, b.calls, b.whole)
		}
	}
}

func TestPharMatchAcrossMembers(t *testing.T) {
	a := phartest.Archive{Members: []phartest.Member{
		{Name: "index.php", Data: "<?php echo date('Y');"},
		{Name: "lib/a.php", Data: "<?php echo 'one';"},
		{Name: "lib/b.php", Data: "<?php echo 'two';"},
	}}
	check := func(what string, want int) {
		t.Helper()
		hits, err := ScanPhar(a.Bytes(), false, func(b []byte) ([]Match, error) {
			if bytes.Contains(b, []byte("'one'")) && bytes.Contains(b, []byte("'two'")) {
				return []Match{{RuleName: "two-items"}}, nil
			}
			return nil, nil
		})
		if err != nil || len(hits) != want || want > 0 && hits[0].Part != "" {
			t.Errorf("%s: matches = %+v, %v, want %d", what, hits, err, want)
		}
	}
	check("entry point that runs code", 0)
	a.Members[0].Data = "<?php echo 'example';"
	check("plain entry point", 0)
	a.Meta = "application data"
	check("metadata", 0)
	a.Unsigned = true
	check("no signature", 0)
	a.Members[2].Data += " ?> <p>text</p>"
	check("page text", 0)
	a.Extra = "x"
	check("bytes the list does not describe", 1)
	a.Extra = ""
	a.CountDelta = -1
	check("member the list does not name", 1)
}
