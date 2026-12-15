package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

func TestPlainLogReadAhead(t *testing.T) {
	l := testLimits(t)
	l.MaxInputBytes = 7
	g, err := newLedger(l)
	if err != nil {
		t.Fatal(err)
	}
	raw := &countingReader{r: strings.NewReader(strings.Repeat("x", maxLine))}
	lines, content, err := logReader(raw, g.input.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if raw.n != 2 {
		t.Errorf("gzip detection read %d bytes, want two", raw.n)
	}
	err = eachLine(lines, func(logLine) error {
		t.Fatal("partial line reached the converter")
		return nil
	})
	if err == nil || !errors.Is(g.refused(err), errLimits) || raw.n != l.MaxInputBytes+1 || content.n != l.MaxInputBytes {
		t.Fatalf("read %d, counted %d, refusal %v", raw.n, content.n, g.refused(err))
	}
}

func TestRefusedNamesDoNotGrowCollisionSets(t *testing.T) {
	g := testLedger(t)
	g.l.MaxEntries = 1
	p := newPseudonyms(nil, nil, g)
	if _, _, err := p.name("crawl-key", []byte("first"), 8); err != nil {
		t.Fatal(err)
	}
	for kind, issue := range map[string]func(string) (string, error){
		"site": p.site, "account": p.account, "episode": p.episode,
	} {
		if name, err := issue("second"); !errors.Is(err, errLimits) || name != "" || len(p.seen) != 1 || len(p.named) != 0 {
			t.Errorf("%s refusal: %v, %d kinds, %d names", kind, err, len(p.seen), len(p.named))
		}
	}
}

func TestLogIdentityEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "copy")
	if err := os.WriteFile(path, []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := testLedger(t)
	g.l.MaxEntries = 1
	c := newConverter(osFS{}, nil, nil, newPseudonyms(nil, nil, g), testNow)
	err := c.readInput(path, &crawlreplay.Input{}, func(logLine) error { return nil })
	if !errors.Is(err, errLimits) || len(c.files) != 1 || len(c.content) != 0 {
		t.Fatalf("after file identity: err=%v files=%d digests=%d", err, len(c.files), len(c.content))
	}
}

func TestConvertMetadataBoundary(t *testing.T) {
	logs, gz := defaultLogs()
	for k := range logs {
		logs[k] = ""
	}
	f := newFixture(t, logs, gz)
	// Inventory has two sites, three aliases, three log paths and two
	// addresses. Labels have two rules and a prefix. Evidence has one
	// proof. Four pseudonyms, four registry names and three empty file
	// identities complete the conversion.
	const need = 10 + 3 + 1 + 4 + 4 + 3
	args := func(n int) []string {
		return f.argsWithLimits(t, func(_ fixture, m map[string]any) { m["max_entries"] = n })
	}
	for _, existing := range []bool{false, true} {
		var before []byte
		if existing {
			before = mustRead(t, f.registry)
			f.out += ".next"
			f.volume += ".next"
			f.manifest += ".next"
		}
		if err := run(args(need-1), io.Discard, testEnv()); !errors.Is(err, errLimits) {
			t.Fatalf("existing=%v: one entry short: %v", existing, err)
		}
		if existing {
			assertUnpublished(t, f)
			if !bytes.Equal(before, mustRead(t, f.registry)) {
				t.Fatal("refusal changed registry")
			}
		} else {
			assertNoOutputs(t, f)
		}
		if err := run(args(need), io.Discard, testEnv()); err != nil {
			t.Fatalf("existing=%v: exact entry limit: %v", existing, err)
		}
	}
}

func TestConvertRejectsOversizeLimitsBeforeOtherOpens(t *testing.T) {
	logs, gz := defaultLogs()
	f := newFixture(t, logs, gz)
	path := filepath.Join(f.dir, "limits.json")
	raw := mustRead(t, testLimitsFile)
	raw = append(raw, bytes.Repeat([]byte(" "), crawlreplay.MaxLimitsFileBytes-len(raw))...)
	args := f.args()
	args[slices.Index(args, "--limits")+1] = path
	if err := os.WriteFile(path, append(raw, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := newFaultFS("", 0)
	e := testEnv()
	e.fs = fs
	if err := run(args, io.Discard, e); !errors.Is(err, errLimits) || fs.counts["open"] != 1 || fs.counts["createtemp"] != 0 || fs.open != 0 {
		t.Fatalf("oversize limits: err=%v calls=%v leaked=%d", err, fs.counts, fs.open)
	}
	assertNoOutputs(t, f)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(args, io.Discard, e); err != nil {
		t.Fatalf("exact size: %v", err)
	}
}

func TestConvertRefusesRowsBeforeIssuingBindings(t *testing.T) {
	logs, gz := defaultLogs()
	f := newFixture(t, logs, gz)
	// The first two records have the same client. A different client on
	// the third record would collide if the converter processed it.
	for _, field := range []string{"max_site_records", "max_rows"} {
		t.Run(field, func(t *testing.T) {
			e := testEnv()
			e.digest = prefixDigest("crawl-binding")
			args := f.argsWithLimits(t, func(_ fixture, m map[string]any) {
				if field == "max_rows" {
					m[field] = 3 // two records and one volume
				} else {
					m[field] = 2
				}
			})
			if err := run(args, io.Discard, e); !errors.Is(err, errLimits) {
				t.Fatalf("over-budget record: %v, want errLimits", err)
			}
			assertNoOutputs(t, f)
		})
	}
}
