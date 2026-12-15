package crawlreplay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeClock is the deterministic time a budget runner reads.
type fakeClock struct{ t time.Time }

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_790_000_000, 0)} }

func (c *fakeClock) Now() time.Time { return c.t }

// fakeFile is one synthetic log: its identity, its length, how long a data
// read takes and every read that moved data since it was created, rotated or
// truncated.
type fakeFile struct {
	identity string
	size     int64
	slow     time.Duration
	reads    [][2]int64 // offset and length
}

// fakeFiles is a BudgetSource over synthetic files on a fake clock.
type fakeFiles struct {
	clock *fakeClock
	files map[string]*fakeFile
	next  int
}

func newFakeFiles(c *fakeClock) *fakeFiles {
	return &fakeFiles{clock: c, files: map[string]*fakeFile{}}
}

func (fs *fakeFiles) identity() string {
	fs.next++
	return fmt.Sprintf("file-%d", fs.next)
}

// Write creates path with n bytes.
func (fs *fakeFiles) Write(path string, n int64) {
	fs.files[path] = &fakeFile{identity: fs.identity(), size: n}
}

// Rotate replaces path by a new file of n bytes.
func (fs *fakeFiles) Rotate(path string, n int64) {
	f := fs.files[path]
	f.identity, f.size, f.reads = fs.identity(), n, nil
}

// Truncate shrinks path to n bytes in place, keeping its identity.
func (fs *fakeFiles) Truncate(path string, n int64) {
	f := fs.files[path]
	f.size, f.reads = n, nil
}

// Slow makes every data read of path cost d; zero makes reads instant.
func (fs *fakeFiles) Slow(path string, d time.Duration) { fs.files[path].slow = d }

// ReadAt serves the runner. A stat and an instant read cost no time. A slow
// read costs d when the deadline allows it; otherwise it spends the time
// left and times out without moving data.
func (fs *fakeFiles) ReadAt(path string, offset int64, p []byte, deadline time.Time) (string, int64, int, error) {
	f := fs.files[path]
	if f == nil {
		return "", 0, 0, os.ErrNotExist
	}
	if len(p) == 0 {
		return f.identity, f.size, 0, nil
	}
	if f.slow > 0 {
		if left := deadline.Sub(fs.clock.t); f.slow > left {
			fs.clock.t = fs.clock.t.Add(max(0, left))
			return f.identity, f.size, 0, context.DeadlineExceeded
		}
		fs.clock.t = fs.clock.t.Add(f.slow)
	}
	if offset >= f.size {
		return f.identity, f.size, 0, io.EOF
	}
	n := min(int64(len(p)), f.size-offset)
	f.reads = append(f.reads, [2]int64{offset, n})
	if n < int64(len(p)) {
		return f.identity, f.size, int(n), io.EOF
	}
	return f.identity, f.size, int(n), nil
}

// Contiguous reports that the reads of path covered exactly its first n
// bytes, in order, with no gap or overlap.
func (fs *fakeFiles) Contiguous(path string, n int64) bool {
	var next int64
	for _, r := range fs.files[path].reads {
		if r[0] != next {
			return false
		}
		next += r[1]
	}
	return next == n
}

// budgetFiles splits each account/site path into an inventory file.
func budgetFiles(paths ...string) []BudgetFile {
	out := make([]BudgetFile, 0, len(paths))
	for _, p := range paths {
		account, site, _ := strings.Cut(p, "/")
		out = append(out, BudgetFile{Account: account, Site: site, Path: p})
	}
	return out
}

func TestResourceBudgetRunner(t *testing.T) {
	clock := newFakeClock()
	fs := newFakeFiles(clock)
	files := budgetFiles("a1/s1", "a1/s2", "a2/s3", "a3/s4")
	for _, f := range files {
		fs.Write(f.Path, 10_000)
	}
	fs.Slow("a1/s1", 2*time.Second)
	b := ReadBudget{PerFileBytes: 4000, PerTickBytes: 6000, PerFile: 300 * time.Millisecond, PerTick: time.Second}
	r, err := NewBudgetRunner(b, clock.Now, fs)
	if err != nil {
		t.Fatal(err)
	}
	progress := map[string]int64{}
	for i := range 12 {
		if i == 1 {
			fs.Slow("a1/s1", 0)
		}
		tk, tickErr := r.Tick(files)
		if tickErr != nil {
			t.Fatal(tickErr)
		}
		var sum int64
		for site, n := range tk.Read {
			if n < 0 || n > b.PerFileBytes || tk.Spent[site] > b.PerFile {
				t.Fatalf("file: %+v", tk)
			}
			progress[site] += n
			sum += n
		}
		if sum != tk.Total || sum > b.PerTickBytes || tk.Elapsed > b.PerTick {
			t.Fatalf("tick: %+v", tk)
		}
		if i == 0 && (tk.Spent["s1"] != b.PerFile || tk.Read["s1"] != 0 || tk.Read["s3"] != 4000 || tk.Read["s4"] != 2000) {
			t.Fatalf("stall blocked peers: %+v", tk)
		}
		if i == 1 && tk.Read["s2"] != 4000 {
			t.Fatalf("site cursor: %+v", tk)
		}
	}
	for _, f := range files {
		if progress[f.Site] != 10000 || !fs.Contiguous(f.Path, 10000) {
			t.Fatalf("resume: %v", progress)
		}
	}
	fs.Rotate("a2/s3", 10500)
	tk, err := r.Tick(files)
	if err != nil || !slices.Equal(tk.Rotated, []string{"s3"}) || tk.Read["s3"] != 4000 {
		t.Fatalf("rotate: %+v %v", tk, err)
	}
	fs.Truncate("a2/s3", 500)
	tk, err = r.Tick(files)
	if err != nil || !slices.Equal(tk.Rotated, []string{"s3"}) || tk.Read["s3"] != 500 {
		t.Fatalf("truncate: %+v %v", tk, err)
	}
	for _, bad := range []ReadBudget{{0, 1, 1, 1}, {1, 0, 1, 1}, {1, 1, 0, 1}, {1, 1, 1, 0}} {
		if _, badErr := NewBudgetRunner(bad, clock.Now, fs); badErr == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	// A total deadline shorter than a file turn stops the first tick.
	fs.Rotate("a1/s1", 10000)
	fs.Slow("a1/s1", 2*time.Second)
	b.PerTick = 100 * time.Millisecond
	r, err = NewBudgetRunner(b, clock.Now, fs)
	if err != nil {
		t.Fatal(err)
	}
	tk, err = r.Tick(files)
	if err != nil || tk.Elapsed != b.PerTick || tk.Total != 0 {
		t.Fatalf("time cap: %+v %v", tk, err)
	}
	// The next tick starts at the next account: all 500 bytes left in s3,
	// then a full turn for s4. Starting again at a1 would give s4 only the
	// 1500 bytes left after s2.
	tk, err = r.Tick(files)
	if err != nil || tk.Read["s3"] != 500 || tk.Read["s4"] != 4000 {
		t.Fatalf("account cursor: %+v %v", tk, err)
	}
}

// overrunSource is a source whose every call takes longer than allowed, or
// fails, as a real filesystem can.
type overrunSource struct {
	clock *fakeClock
	cost  time.Duration
	err   error
}

func (s *overrunSource) ReadAt(_ string, _ int64, p []byte, _ time.Time) (string, int64, int, error) {
	s.clock.t = s.clock.t.Add(s.cost)
	if s.err != nil {
		return "", 0, 0, s.err
	}
	return "file", 100, len(p), nil
}

func TestBudgetRunnerFailsClosed(t *testing.T) {
	clock := newFakeClock()
	b := ReadBudget{PerFileBytes: 10, PerTickBytes: 20, PerFile: time.Second, PerTick: 2 * time.Second}
	files := budgetFiles("a1/s1", "a2/s2")
	// An operation past its deadline is recorded as it happened, never
	// clipped, and fails the tick.
	r, err := NewBudgetRunner(b, clock.Now, &overrunSource{clock: clock, cost: 1500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	tk, err := r.Tick(files)
	if !errors.Is(err, ErrMeasurement) || tk.Spent["s1"] != 1500*time.Millisecond || tk.Elapsed != 1500*time.Millisecond {
		t.Fatalf("overrun: %+v %v", tk, err)
	}
	// Errors other than a stall or the end of a file are returned.
	r, err = NewBudgetRunner(b, clock.Now, &overrunSource{clock: clock, err: os.ErrPermission})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Tick(files); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("source error: %v", err)
	}
	for name, bad := range map[string][]BudgetFile{
		"duplicate site": budgetFiles("a1/s1", "a2/s1"),
		"no account":     {{Site: "s1", Path: "p"}},
		"no site":        {{Account: "a1", Path: "p"}},
		"no path":        {{Account: "a1", Site: "s1"}},
	} {
		if _, err = r.Tick(bad); !errors.Is(err, ErrParams) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err = NewBudgetRunner(b, nil, &overrunSource{clock: clock}); !errors.Is(err, ErrParams) {
		t.Fatalf("no clock: %v", err)
	}
	if _, err = NewBudgetRunner(b, clock.Now, nil); !errors.Is(err, ErrParams) {
		t.Fatalf("no source: %v", err)
	}
}

// A file replaced between the stat and the read loses its offset: the
// bytes moved are charged and the file starts again from zero.
func TestBudgetRunnerRotationDuringRead(t *testing.T) {
	clock := newFakeClock()
	fs := newFakeFiles(clock)
	files := budgetFiles("a1/s1")
	fs.Write("a1/s1", 1000)
	b := ReadBudget{PerFileBytes: 400, PerTickBytes: 400, PerFile: time.Second, PerTick: time.Second}
	r, err := NewBudgetRunner(b, clock.Now, &rotatingSource{fakeFiles: fs, path: "a1/s1"})
	if err != nil {
		t.Fatal(err)
	}
	tk, err := r.Tick(files)
	if err != nil || tk.Read["s1"] != 400 || !slices.Equal(tk.Rotated, []string{"s1"}) {
		t.Fatalf("rotated read: %+v %v", tk, err)
	}
	tk, err = r.Tick(files)
	if err != nil || tk.Read["s1"] != 400 || len(tk.Rotated) != 0 || !fs.Contiguous("a1/s1", 400) {
		t.Fatalf("restart: %+v %v", tk, err)
	}
}

// rotatingSource replaces path with a new file right after its first data read.
type rotatingSource struct {
	*fakeFiles
	path    string
	rotated bool
}

func (s *rotatingSource) ReadAt(path string, offset int64, p []byte, deadline time.Time) (string, int64, int, error) {
	_, _, n, err := s.fakeFiles.ReadAt(path, offset, p, deadline)
	if len(p) > 0 && !s.rotated {
		s.rotated = true
		s.Rotate(s.path, 1000)
	}
	f := s.files[path]
	return f.identity, f.size, n, err
}

// Budgets and ticks keep their durations in integer nanoseconds, and the
// strict decoder reads back what the report writer wrote.
func TestBudgetJSON(t *testing.T) {
	b := ReadBudget{PerFileBytes: 4096, PerTickBytes: 6144, PerFile: time.Minute, PerTick: 2 * time.Minute}
	raw, err := json.Marshal(b)
	if err != nil || string(raw) != `{"per_file_bytes":4096,"per_tick_bytes":6144,"per_file":60000000000,"per_tick":120000000000}` {
		t.Fatalf("budget: %s %v", raw, err)
	}
	var back ReadBudget
	if err = DecodeStrictJSON(raw, &back); err != nil || back != b {
		t.Fatalf("budget back: %+v %v", back, err)
	}
	for _, bad := range []string{`{"per_file":"1m0s"}`, `{"per_file":1,"extra":1}`, `{"per_file":null}`} {
		if DecodeStrictJSON([]byte(bad), &back) == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	site := "dom-000000.example"
	tk := BudgetTick{Read: map[string]int64{site: 10}, Total: 10, Rotated: []string{site}, Elapsed: time.Second,
		Spent: map[string]time.Duration{site: time.Millisecond}}
	raw, err = json.Marshal(tk)
	if err != nil || string(raw) != `{"read":{"dom-000000.example":10},"total":10,"rotated":["dom-000000.example"],"elapsed":1000000000,"spent":{"dom-000000.example":1000000}}` {
		t.Fatalf("tick: %s %v", raw, err)
	}
	var tb BudgetTick
	if err = DecodeStrictJSON(raw, &tb); err != nil || !maps.Equal(tb.Read, tk.Read) || tb.Total != tk.Total ||
		!slices.Equal(tb.Rotated, tk.Rotated) || tb.Elapsed != tk.Elapsed || !maps.Equal(tb.Spent, tk.Spent) {
		t.Fatalf("tick back: %+v %v", tb, err)
	}
}

type budgetReadFunc func(string, int64, []byte, time.Time) (string, int64, int, error)

func (fn budgetReadFunc) ReadAt(path string, offset int64, p []byte, deadline time.Time) (string, int64, int, error) {
	return fn(path, offset, p, deadline)
}

func TestBudgetRunnerShrinkAboveOffset(t *testing.T) {
	for _, during := range []bool{false, true} {
		clock := newFakeClock()
		fs := newFakeFiles(clock)
		files := budgetFiles("a/s")
		fs.Write("a/s", 100)
		src := budgetReadFunc(func(path string, off int64, p []byte, deadline time.Time) (string, int64, int, error) {
			id, size, n, err := fs.ReadAt(path, off, p, deadline)
			if during && n > 0 && size == 100 {
				fs.Truncate(path, 80)
				size = 80
			}
			return id, size, n, err
		})
		r, err := NewBudgetRunner(ReadBudget{10, 10, time.Second, time.Second}, clock.Now, src)
		if err != nil {
			t.Fatal(err)
		}
		first, err := r.Tick(files)
		if err != nil || first.Total != 10 {
			t.Fatalf("first: %+v %v", first, err)
		}
		if !during {
			fs.Truncate("a/s", 80)
		}
		second, err := r.Tick(files)
		if err != nil || second.Total != 10 || !fs.Contiguous("a/s", 10) || !slices.Equal(append(first.Rotated, second.Rotated...), []string{"s"}) {
			t.Errorf("during=%v: %+v then %+v, reads %v, err %v", during, first, second, fs.files["a/s"].reads, err)
		}
	}
}

func TestBudgetRunnerPartialRead(t *testing.T) {
	for _, stop := range []error{io.EOF, context.DeadlineExceeded, os.ErrPermission} {
		clock := newFakeClock()
		var offsets []int64
		src := budgetReadFunc(func(_ string, off int64, p []byte, deadline time.Time) (string, int64, int, error) {
			if len(p) == 0 {
				return "file", 100, 0, nil
			}
			offsets = append(offsets, off)
			if stop == os.ErrPermission {
				return "", 0, 3, stop
			}
			if stop == context.DeadlineExceeded {
				clock.t = deadline
			}
			return "file", 100, 3, stop
		})
		r, err := NewBudgetRunner(ReadBudget{10, 10, time.Second, time.Second}, clock.Now, src)
		if err != nil {
			t.Fatal(err)
		}
		files := budgetFiles("a/s")
		tk, err := r.Tick(files)
		if tk.Total != 3 || tk.Read["s"] != 3 {
			t.Fatalf("partial %v: %+v", stop, tk)
		}
		if stop == os.ErrPermission {
			if !errors.Is(err, stop) {
				t.Fatalf("lost source error: %+v %v", tk, err)
			}
			continue
		}
		if err != nil || stop == context.DeadlineExceeded && tk.Spent["s"] != time.Second {
			t.Fatalf("stop %v: %+v %v", stop, tk, err)
		}
		if _, err = r.Tick(files); err != nil || !slices.Equal(offsets, []int64{0, 3}) {
			t.Fatalf("resume: %v %v", offsets, err)
		}
	}
}

func TestBudgetRunnerStopsBeforeStat(t *testing.T) {
	clock := newFakeClock()
	calls := 0
	now := func() time.Time {
		calls++
		if calls == 3 {
			clock.t = clock.t.Add(time.Second)
		}
		return clock.Now()
	}
	src := budgetReadFunc(func(string, int64, []byte, time.Time) (string, int64, int, error) {
		t.Fatal("started metadata at the tick deadline")
		return "", 0, 0, nil
	})
	r, err := NewBudgetRunner(ReadBudget{10, 10, time.Second, time.Second}, now, src)
	if err != nil {
		t.Fatal(err)
	}
	tk, err := r.Tick(budgetFiles("a/s"))
	if err != nil || tk.Elapsed != time.Second || len(tk.Read) != 0 {
		t.Fatalf("tick: %+v %v", tk, err)
	}
}

func TestBudgetRunnerRefusesRepeatedPath(t *testing.T) {
	clock := newFakeClock()
	fs := newFakeFiles(clock)
	fs.Write("a/s", 100)
	r, err := NewBudgetRunner(ReadBudget{10, 20, time.Second, time.Second}, clock.Now, fs)
	if err != nil {
		t.Fatal(err)
	}
	files := []BudgetFile{{"a", "s", "a/s"}, {"b", "t", "a/s"}}
	if _, err = r.Tick(files); !errors.Is(err, ErrParams) || len(fs.files["a/s"].reads) != 0 {
		t.Fatalf("repeated path: %v", err)
	}
}
