package parseworker

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/phar/phartest"
	"github.com/pidginhost/csm/internal/workerproc"
)

func partsOf(parts ...phar.Part) []byte {
	var buf bytes.Buffer
	_ = writeParts(&buf, parts)
	return buf.Bytes()
}

func TestSplitPharInWorker(t *testing.T) {
	l := testLister(t, "")
	data := phartest.Vendored(true)
	want, ok := phar.Split(data, pharSpare)
	if !ok {
		t.Fatal("the test archive cannot be split")
	}
	got, ok := l.SplitPhar(data)
	if !ok || !slices.EqualFunc(got, want, func(a, b phar.Part) bool {
		return a.Label == b.Label && a.Start == b.Start && a.End == b.End &&
			(a.Unpacked == nil) == (b.Unpacked == nil) && bytes.Equal(a.Unpacked, b.Unpacked)
	}) {
		t.Fatalf("parts = %+v, %v, want %+v", got, ok, want)
	}
	// Refusing an archive is an answer, not a failure of the worker.
	for range workerproc.ConsecutiveFailureLimit + 1 {
		if parts, ok := l.SplitPhar(data[:100]); ok || parts != nil {
			t.Fatalf("a truncated list was split: %+v", parts)
		}
	}
	// Neither is an archive that PHP opens but the list does not explain.
	for name, odd := range phartest.Opened() {
		want, complete := phar.Split(odd, pharSpare)
		for range workerproc.ConsecutiveFailureLimit + 1 {
			if parts, ok := l.SplitPhar(odd); ok != complete || len(parts) != len(want) {
				t.Fatalf("%s: %d parts, complete = %v, want %d, %v", name, len(parts), ok, len(want), complete)
			}
		}
	}
	if _, ok := l.SplitPhar(data); !ok {
		t.Fatal("refused archives stopped the worker")
	}
}

// No worker answer may leave bytes of the archive out unnoticed.
func TestReadPartsRefusesIncompleteReplies(t *testing.T) {
	const size = 10
	stub, rest := phar.Part{Label: "stub", End: 4}, phar.Part{Label: "file list", Start: 4, End: size}
	packed := phar.Part{Label: "member", Start: 4, End: size, Unpacked: []byte("content")}
	if parts, err := readParts(partsOf(stub, packed), size, true); err != nil || len(parts) != 2 || string(parts[1].Unpacked) != "content" {
		t.Fatalf("sound reply = %+v, %v", parts, err)
	}
	huge := partsOf(stub, packed)
	copy(huge[len(huge)-len("membercontent")-10:], bytes.Repeat([]byte{0xff}, 8))
	for name, raw := range map[string][]byte{
		"empty":            nil,
		"end missing":      partsOf(stub),
		"start missing":    partsOf(rest),
		"gap":              partsOf(stub, phar.Part{Label: "x", Start: 5, End: size}),
		"overlap":          partsOf(stub, phar.Part{Label: "x", Start: 3, End: size}),
		"past the end":     partsOf(stub, phar.Part{Label: "x", Start: 4, End: size + 1}),
		"empty part":       partsOf(stub, phar.Part{Label: "x", Start: 4, End: 4}, rest),
		"negative end":     partsOf(stub, phar.Part{Label: "x", Start: 4, End: math.MinInt}),
		"no label":         partsOf(stub, phar.Part{Start: 4, End: size}),
		"line in label":    partsOf(stub, phar.Part{Label: "a\nb", Start: 4, End: size}),
		"long label":       partsOf(stub, phar.Part{Label: string(bytes.Repeat([]byte("x"), maxPartLabel+1)), Start: 4, End: size}),
		"cut in the head":  partsOf(stub, rest)[:40],
		"cut in the label": partsOf(stub, rest)[:len(partsOf(stub, rest))-1],
		"cut in the data":  partsOf(stub, packed)[:len(partsOf(stub, packed))-1],
		"huge data":        huge,
		"more after it":    append(partsOf(stub, rest), 'x'),
	} {
		if parts, err := readParts(raw, size, true); err == nil {
			t.Errorf("%s: accepted %+v", name, parts)
		}
	}
}

func TestSplitPharKeepsArchiveWholeOnWorkerLies(t *testing.T) {
	for _, mode := range []string{"null-reply", "missing-count", "unsealed", "incomplete-with-count", "crash"} {
		if parts, ok := testLister(t, mode).SplitPhar(phartest.Vendored(false)); ok || parts != nil {
			t.Errorf("%s: parts = %+v", mode, parts)
		}
	}
}

// The daemon kills a worker whose reply it refuses, so no archive may make an
// honest worker send one.
func FuzzSplitPhar(f *testing.F) {
	f.Add(phartest.Vendored(true))
	f.Add(phartest.Vendored(false)[:200])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		reply, fds := splitPhar([]*os.File{fuzzFile(t, "in.phar", data)})
		defer func() {
			for _, fd := range fds {
				_ = fd.Close()
			}
		}()
		var res SplitPharResult
		if reply.Error != "" || json.Unmarshal(reply.Payload, &res) != nil || len(fds) == 0 && !res.Whole {
			t.Fatalf("reply %+v with %d descriptors", reply, len(fds))
		}
		if len(fds) == 0 {
			return
		}
		raw, err := readSealed(fds, maxPartsReply)
		if err != nil {
			t.Fatal(err)
		}
		parts, err := readParts(raw, uint64(len(data)), !res.Whole)
		if err != nil {
			t.Fatal(err)
		}
		if !validPartLabels(parts, !res.Whole) {
			t.Fatalf("invalid labels in %+v", parts)
		}
	})
}

// A worker taken over by one archive answers with bytes of its own.
func FuzzSplitPharReply(f *testing.F) {
	data := phartest.Vendored(true)
	parts, _ := phar.Split(data, pharSpare)
	f.Add(partsOf(parts...))
	f.Add(partsOf(parts[:2]...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		handler := func(context.Context, workerproc.Frame, []*os.File) (workerproc.Frame, []*os.File) {
			return pharResult(false), []*os.File{memfdWith(raw)}
		}
		l := fuzzLister(t, handler)
		defer func() { _ = l.Stop() }()
		got, ok := l.SplitPhar(data)
		if !ok {
			return
		}
		at := 0
		for _, p := range got {
			if p.Start != at || p.End <= at || p.Label == "" {
				t.Fatalf("accepted part %+v at %d", p, at)
			}
			at = p.End
		}
		if at != len(data) {
			t.Fatalf("accepted parts that end at %d of %d", at, len(data))
		}
	})
}

func TestPharReplyEnforcesSplitLimits(t *testing.T) {
	parts := make([]phar.Part, phar.MaxMembers+4)
	for i := range parts {
		parts[i] = phar.Part{Label: "x", Start: i, End: i + 1}
	}
	if _, err := readParts(partsOf(parts...), uint64(len(parts)), true); err == nil {
		t.Error("accepted too many parts")
	}
}

func TestSplitPharRequiresExplicitWorkerDecision(t *testing.T) {
	data := phartest.Vendored(false)
	parts, _ := phar.Split(data, pharSpare)
	l := fuzzLister(t, func(context.Context, workerproc.Frame, []*os.File) (workerproc.Frame, []*os.File) {
		return workerproc.Frame{Payload: []byte("null")}, []*os.File{memfdWith(partsOf(parts...))}
	})
	defer func() { _ = l.Stop() }()
	if _, ok := l.SplitPhar(data); ok {
		t.Fatal("accepted a null decision with a descriptor")
	}
}

func TestSplitPharRefusesFalseLabels(t *testing.T) {
	data := phartest.Vendored(false)
	parts, _ := phar.Split(data, pharSpare)
	parts[2].Label = "stub"
	l := fuzzLister(t, func(context.Context, workerproc.Frame, []*os.File) (workerproc.Frame, []*os.File) {
		return pharResult(false), []*os.File{memfdWith(partsOf(parts...))}
	})
	defer func() { _ = l.Stop() }()
	if _, ok := l.SplitPhar(data); ok {
		t.Fatal("accepted a second stub")
	}
}

func TestSplitPharDoesNotQueueBehindZip(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	l := fuzzLister(t, func(_ context.Context, req workerproc.Frame, _ []*os.File) (workerproc.Frame, []*os.File) {
		if req.Op == OpListZip {
			close(entered)
			<-release
			return workerproc.Frame{Payload: []byte(`{"entries":0}`)}, []*os.File{memfdWith(nil)}
		}
		return pharResult(true), nil
	})
	defer func() { _ = l.Stop() }()
	f := fuzzFile(t, "empty.zip", nil)
	done := make(chan error, 1)
	go func() { done <- l.ListZip(context.Background(), f, 0, 0, nil) }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("zip listing ended early: %v", err)
	}
	split := make(chan bool, 1)
	go func() { _, ok := l.SplitPhar(phartest.Vendored(false)); split <- ok }()
	select {
	case ok := <-split:
		if ok {
			t.Error("unexpected split")
		}
	case <-time.After(500 * time.Millisecond):
		t.Error("split waited for an occupied worker")
	}
	close(release)
	if err := <-done; err != nil {
		t.Errorf("zip listing failed: %v", err)
	}
}

// The worker also needs time to start, and to read and write the parts.
func TestSplitPharEndsWellBeforeTheCall(t *testing.T) {
	if 2*phar.SplitTimeout > pharTimeout {
		t.Fatalf("a split may take %v of the call's %v", phar.SplitTimeout, pharTimeout)
	}
}

// PHP archives can be slow to unpack on purpose. What was found up to then has
// to come back before the daemon gives up on the worker.
func TestSplitPharReturnsWhatASlowArchiveHas(t *testing.T) {
	data := phartest.Archive{Unsigned: true, Members: []phartest.Member{
		{Name: "a.php", Data: "<?php echo 'packed';", Gzip: true},
		{Name: "slow", Data: "x", Flags: 0x1000, Stored: phartest.SlowDeflate(64 << 20)},
	}}.Bytes()
	l := testLister(t, "")
	start := time.Now()
	parts, complete := l.SplitPhar(data)
	if complete || len(parts) < 3 || parts[2].MemberName() != "a.php" || string(parts[2].Unpacked) != "<?php echo 'packed';" {
		t.Fatalf("%d parts after %v, complete = %v", len(parts), time.Since(start), complete)
	}
}
