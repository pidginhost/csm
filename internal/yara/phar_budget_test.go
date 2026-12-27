package yara

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/phar/phartest"
)

func TestPharScanBudgetFallback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		delay     time.Duration
		err       error
		wantCalls int
	}{
		{"late final part", time.Minute, nil, 5},
		{"deadline reached", 0, context.DeadlineExceeded, 5},
		{"small archive", 3 * time.Second, nil, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				data := phartest.Archive{Members: []phartest.Member{{Name: "one", Data: "text"}}}.Bytes()
				calls := 0
				hits, err := ScanPhar(data, false, func(b []byte) ([]Match, error) {
					calls++
					if len(b) == len(data) {
						return []Match{{RuleName: "whole"}}, nil
					}
					if calls == tc.wantCalls-1 {
						time.Sleep(tc.delay)
						return nil, tc.err
					}
					return nil, nil
				})
				if err != nil || calls != tc.wantCalls || len(hits) != 1 || hits[0].RuleName != "whole" || hits[0].Part != "" {
					t.Fatalf("got %d calls, %+v, %v, want %d calls and a whole-file hit", calls, hits, err, tc.wantCalls)
				}
			})
		})
	}
}

func TestPharBudgetPreservesPartsAndWholeErrors(t *testing.T) {
	data := phartest.Vendored(false)
	var lengths []int
	hits, err := ScanPhar(data, false, func(b []byte) ([]Match, error) {
		lengths = append(lengths, len(b))
		switch len(lengths) {
		case 1:
			return []Match{{RuleName: "first"}}, nil
		case 2:
			return nil, context.DeadlineExceeded
		default:
			return []Match{{RuleName: "first"}, {RuleName: "second"}}, nil
		}
	})
	if err != nil || len(lengths) != 3 || lengths[2] != len(data) || len(hits) != 2 || hits[0].Part != "stub" || hits[1].Part != "" {
		t.Fatalf("lengths %v, hits %+v, err %v", lengths, hits, err)
	}
	lengths = nil
	_, err = ScanPhar(data, false, func(b []byte) ([]Match, error) {
		lengths = append(lengths, len(b))
		return nil, context.DeadlineExceeded
	})
	if !errors.Is(err, context.DeadlineExceeded) || !slices.Equal(lengths, []int{len(phartest.Stub), len(data)}) {
		t.Fatalf("lengths %v, err %v", lengths, err)
	}
}

// The parts of a small archive can be much larger than the archive. Its time
// follows what they hold, up to the fixed limit.
func TestPharBudgetCoversUnpackedPadding(t *testing.T) {
	for padding, want := range map[int]string{512 << 10: `member "b.txt"`, 2 << 20: ""} {
		synctest.Test(t, func(t *testing.T) {
			data := phartest.Archive{Members: []phartest.Member{
				{Name: "a.txt", Data: strings.Repeat(" ", padding), Gzip: true},
				{Name: "b.txt", Data: phartest.ProxyHead + phartest.ProxyTail, Gzip: true},
			}}.Bytes()
			whole := false
			hits, err := ScanPhar(data, false, func(b []byte) ([]Match, error) {
				time.Sleep(time.Duration(len(b)) * 8 * time.Microsecond)
				whole = whole || len(b) == len(data)
				return joined(b)
			})
			part := ""
			if len(hits) == 1 {
				part = hits[0].Part
			}
			if err != nil || part != want || whole != (want == "") {
				t.Errorf("%d bytes of padding: matches %+v, whole file scanned %v, %v", padding, hits, whole, err)
			}
		})
	}
}
