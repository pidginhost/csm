package yara

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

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
	if m, err := ScanPhar(data, joined); err != nil || len(m) != 0 {
		t.Fatalf("split scan = %+v, %v", m, err)
	}
	defer func(d time.Duration) { pharScanBudget = d }(pharScanBudget)
	pharScanBudget = -time.Second
	if m, err := ScanPhar(data, joined); err != nil || len(m) != 1 || m[0].Part != "" {
		t.Fatalf("scan without time left = %+v, %v; want one match in the whole file", m, err)
	}
}

// A part that was not scanned must not read as clean.
func TestScanPharReportsAFailedPart(t *testing.T) {
	down := errors.New("engine failed")
	calls := 0
	_, err := ScanPhar(phartest.Vendored(false), func([]byte) ([]Match, error) {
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
	m, err := ScanPhar(phartest.Vendored(false), func(data []byte) ([]Match, error) {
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
}

func (b *pharBackend) ScanBytesChecked([]byte) ([]Match, error) {
	b.calls = append(b.calls, "bytes")
	return nil, nil
}

func (b *pharBackend) ScanFDChecked(*os.File, int64) ([]Match, error) {
	b.calls = append(b.calls, "fd")
	return nil, nil
}

func (b *pharBackend) ScanPharChecked([]byte) ([]Match, error) {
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

func TestPharRetainsWholeFileConditions(t *testing.T) {
	for _, data := range [][]byte{
		phartest.Vendored(false),
		phartest.Archive{Members: []phartest.Member{{Name: "a", Data: "one"}, {Name: "b", Data: "two"}}}.Bytes(),
	} {
		hits, err := ScanPhar(data, func(b []byte) ([]Match, error) {
			if len(b) == len(data) && bytes.HasPrefix(b, []byte("<?php")) {
				return []Match{{RuleName: "archive"}}, nil
			}
			return nil, nil
		})
		if err != nil || len(hits) != 1 || hits[0].RuleName != "archive" || hits[0].Part != "" {
			t.Fatalf("whole-file rule = %+v, %v", hits, err)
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
	var a phartest.Archive
	for i := range 1000 {
		a.Members = append(a.Members, phartest.Member{Name: strconv.Itoa(i), Data: "one"})
	}
	data := a.Bytes()
	calls := 0
	_, err := ScanPhar(data, func(b []byte) ([]Match, error) {
		calls++
		if !bytes.Equal(b, data) {
			t.Fatal("expected a whole-file scan")
		}
		return nil, nil
	})
	if err != nil || calls != 1 {
		t.Fatalf("calls=%d, err=%v", calls, err)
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
	if !slices.Equal(b.calls, []string{"phar bytes", "phar fd", "phar bytes", "phar fd"}) {
		t.Errorf("dispatch = %v", b.calls)
	}
}

func TestPharWholeMatchWithNontrivialEntryPoint(t *testing.T) {
	a := phartest.Archive{Members: []phartest.Member{
		{Name: "index.php", Data: "<?php echo date('Y');"},
		{Name: "lib/a.php", Data: "<?php echo 'one';"},
		{Name: "lib/b.php", Data: "<?php echo 'two';"},
	}}
	check := func(want int) {
		t.Helper()
		hits, err := ScanPhar(a.Bytes(), func(b []byte) ([]Match, error) {
			if bytes.Contains(b, []byte("'one'")) && bytes.Contains(b, []byte("'two'")) {
				return []Match{{RuleName: "two-items"}}, nil
			}
			return nil, nil
		})
		if err != nil || len(hits) != want || want > 0 && hits[0].Part != "" {
			t.Fatalf("whole matches = %+v, %v", hits, err)
		}
	}
	check(1)
	a.Members[0].Data = "<?php echo 'example';"
	check(0)
	a.Meta = "application data"
	check(1)
	a.Meta = ""
	a.Unsigned = true
	check(1)
	a.Unsigned = false
	a.Members[2].Data += " ?> <p>text</p>"
	check(1)
}
