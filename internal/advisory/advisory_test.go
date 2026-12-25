package advisory

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func sampleFeed() Feed {
	return Feed{
		Generated: time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC),
		Sources:   []Source{{Name: "GitHub Advisory Database", License: "CC-BY-4.0", URL: "https://github.com/github/advisory-database", Notice: "Copyright GitHub"}},
		Records: []Record{
			{Ecosystem: Composer, Package: "vendor/pkg", ID: "GHSA-aaaa-bbbb-cccc", CVE: "CVE-2026-0001", Severity: "high", Title: "Injection", URL: "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
				Ranges: []Range{{From: "1.0.0", To: "1.2.4"}, {From: "2.0.0", FromExclusive: true, To: "2.4.6-p9", ToInclusive: true}}},
			{Ecosystem: WordPressPlugin, Package: "some-plugin", ID: "a-b", Severity: "critical", Ranges: []Range{{}}},
		},
	}
}

func signedForm(t *testing.T, f Feed) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteFeed(&buf, f); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFeedSurvivesBothFormats(t *testing.T) {
	want := sampleFeed()
	parsed, err := ParseFeed(bytes.NewReader(signedForm(t, want)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed, want) {
		t.Fatalf("parsed feed = %+v, want %+v", parsed, want)
	}
	var installed bytes.Buffer
	if err = WriteInstalled(&installed, parsed); err != nil {
		t.Fatal(err)
	}
	var got []Record
	head, err := ReadInstalled(bytes.NewReader(installed.Bytes()), func(r Record) { got = append(got, r) })
	if err != nil {
		t.Fatal(err)
	}
	if !head.Generated.Equal(want.Generated) || !reflect.DeepEqual(head.Sources, want.Sources) {
		t.Errorf("header = %+v", head)
	}
	if head.Counts[Composer] != 1 || head.Counts[WordPressPlugin] != 1 || head.Counts[NPM] != 0 {
		t.Errorf("counts = %v", head.Counts)
	}
	if !reflect.DeepEqual(got, want.Records) {
		t.Errorf("records = %+v, want %+v", got, want.Records)
	}
}

func TestParseFeedRefusesBadRecords(t *testing.T) {
	for name, breakIt := range map[string]func(*Feed){
		"unknown ecosystem":     func(f *Feed) { f.Records[0].Ecosystem = "pypi" },
		"no package":            func(f *Feed) { f.Records[0].Package = "" },
		"package with newline":  func(f *Feed) { f.Records[0].Package = "a\nb" },
		"no id":                 func(f *Feed) { f.Records[0].ID = "" },
		"unknown severity":      func(f *Feed) { f.Records[0].Severity = "urgent" },
		"control byte in title": func(f *Feed) { f.Records[0].Title = "a\x1b[31mb" },
		"direction override":    func(f *Feed) { f.Records[0].Title = "a\u202eb" },
		"invalid utf-8 length":  func(f *Feed) { f.Records[0].Title = strings.Repeat("x", maxText+1) },
		"link is not https":     func(f *Feed) { f.Records[0].URL = "javascript:alert(1)" },
		"no range":              func(f *Feed) { f.Records[0].Ranges = nil },
		"too many ranges":       func(f *Feed) { f.Records[0].Ranges = make([]Range, maxRanges+1) },
		"version with a space":  func(f *Feed) { f.Records[0].Ranges[0].To = "1 2" },
		"no records":            func(f *Feed) { f.Records = nil },
		"no sources":            func(f *Feed) { f.Sources = nil },
		"source without licence": func(f *Feed) {
			f.Sources[0].License = ""
		},
		"no time": func(f *Feed) { f.Generated = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			f := sampleFeed()
			breakIt(&f)
			if err := WriteFeed(&bytes.Buffer{}, f); err == nil {
				t.Error("the builder wrote it")
			}
			if err := WriteInstalled(&bytes.Buffer{}, f); err == nil {
				t.Error("the installed form accepted it")
			}
		})
	}
}

func TestParseFeedRefusesHostileInput(t *testing.T) {
	gz := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return b.Bytes()
	}
	good := signedForm(t, sampleFeed())
	for name, data := range map[string][]byte{
		"empty":           nil,
		"not gzip":        []byte("{}"),
		"not json":        gz("nope"),
		"truncated":       good[:len(good)-6],
		"trailing json":   gz(`{"format":2}{"format":1}`),
		"newer format":    gz(`{"format":3,"generated":"2026-12-25T04:00:00Z"}`),
		"bad record":      gz(`{"format":2,"generated":"2026-12-25T04:00:00Z","sources":[{"name":"a","license":"b"}],"advisories":[{"ecosystem":"npm"}]}`),
		"trailing member": append(append([]byte{}, good...), gz("x")...),
	} {
		t.Run(name, func(t *testing.T) {
			if f, err := ParseFeed(bytes.NewReader(data)); err == nil {
				t.Errorf("accepted: %+v", f)
			}
		})
	}
	t.Run("decompression bomb", func(t *testing.T) {
		bomb := gz(`{"format":2,"generated":"` + strings.Repeat(" ", maxFeedBytes+1))
		if _, err := ParseFeed(bytes.NewReader(bomb)); !errors.Is(err, errTooLarge) {
			t.Errorf("err = %v, want errTooLarge", err)
		}
	})
}

func TestReadInstalledRefusesDamage(t *testing.T) {
	var b bytes.Buffer
	if err := WriteInstalled(&b, sampleFeed()); err != nil {
		t.Fatal(err)
	}
	good := b.Bytes()
	for i := range good {
		if _, err := ReadInstalled(bytes.NewReader(good[:i]), func(Record) {}); err == nil {
			t.Fatalf("accepted the first %d of %d bytes", i, len(good))
		}
	}
	if _, err := ReadInstalled(bytes.NewReader(append(append([]byte{}, good...), 0)), func(Record) {}); err == nil {
		t.Error("accepted trailing bytes")
	}
	// A length that claims far more than the file holds must not be allocated.
	huge := append([]byte(magic), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f)
	if _, err := ReadInstalled(bytes.NewReader(huge), func(Record) {}); err == nil {
		t.Error("accepted an absurd length")
	}
}

func TestLoadReportsMissingAndDamaged(t *testing.T) {
	state := t.TempDir()
	if _, err := Load(state, func(Record) {}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing feed err = %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(Path(state)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(Path(state), []byte("junk"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(state, func(Record) {}); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("damaged feed err = %v", err)
	}
}

func FuzzParseFeed(f *testing.F) {
	var good bytes.Buffer
	if err := WriteFeed(&good, sampleFeed()); err != nil {
		f.Fatal(err)
	}
	f.Add(good.Bytes())
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		feed, err := ParseFeed(bytes.NewReader(data))
		if err != nil {
			return
		}
		if err := WriteInstalled(&bytes.Buffer{}, feed); err != nil {
			t.Errorf("accepted a feed that cannot be installed: %v", err)
		}
	})
}

func FuzzReadInstalled(f *testing.F) {
	var good bytes.Buffer
	if err := WriteInstalled(&good, sampleFeed()); err != nil {
		f.Fatal(err)
	}
	f.Add(good.Bytes())
	f.Add([]byte(magic))
	f.Fuzz(func(t *testing.T, data []byte) {
		n := 0
		head, err := ReadInstalled(bytes.NewReader(data), func(r Record) {
			n++
			if err := r.Validate(); err != nil {
				t.Errorf("delivered an invalid record: %v", err)
			}
		})
		if err != nil {
			return
		}
		total := 0
		for _, c := range head.Counts {
			total += c
		}
		if total != n || n == 0 {
			t.Errorf("counts say %d, delivered %d", total, n)
		}
	})
}

func BenchmarkLoad(b *testing.B) {
	f := sampleFeed()
	rec := f.Records[0]
	f.Records = nil
	for i := range 60000 {
		rec.Package = fmt.Sprintf("vendor/pkg%d", i)
		f.Records = append(f.Records, rec)
	}
	var buf bytes.Buffer
	if err := WriteInstalled(&buf, f); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ReadInstalled(bytes.NewReader(buf.Bytes()), func(Record) {}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestInstalledDetectsPrintableDamage(t *testing.T) {
	var b bytes.Buffer
	if err := WriteInstalled(&b, sampleFeed()); err != nil {
		t.Fatal(err)
	}
	data := bytes.Replace(b.Bytes(), []byte("vendor/pkg"), []byte("vendor/bug"), 1)
	if _, err := ReadInstalled(bytes.NewReader(data), func(Record) {}); err == nil {
		t.Fatal("valid-looking corruption accepted")
	}
}

func TestParseFeedChecksInstalledDigest(t *testing.T) {
	data := signedForm(t, sampleFeed())
	data[16] ^= 1
	if _, err := ParseFeed(bytes.NewReader(data)); err == nil {
		t.Fatal("feed with wrong installed digest accepted")
	}
}
