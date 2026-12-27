package yara

import (
	"bytes"
	"errors"
	"os"
	"slices"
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
