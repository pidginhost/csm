package phar

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/phar/phartest"
)

// testSpare lets small archives unpack to what the YARA scan allows them.
const testSpare = 8 << 20

func labels(parts []Part) []string {
	var out []string
	for _, p := range parts {
		out = append(out, p.Label)
	}
	return out
}

// checkCovers fails unless the parts are every byte of data once.
func checkCovers(t *testing.T, data []byte, parts []Part) {
	t.Helper()
	at := 0
	for _, p := range parts {
		if p.Start != at || p.End <= p.Start {
			t.Fatalf("part %s is %d to %d, want it to start at %d", p.Label, p.Start, p.End, at)
		}
		at = p.End
	}
	if at != len(data) {
		t.Fatalf("parts end at %d of %d bytes", at, len(data))
	}
}

func TestSplitReturnsEveryPart(t *testing.T) {
	data := phartest.Archive{
		Alias: "tool.phar", Meta: "archive metadata",
		Members: []phartest.Member{
			{Name: "index.php", Data: "<?php echo 1;", Meta: "member metadata"},
			{Name: "src/", Data: ""},
			{Name: "src/packed.php", Data: strings.Repeat("<?php echo 2;", 50), Gzip: true},
			{Name: "empty.php", Data: "", Gzip: true},
			{Name: "a\n\"b", Data: "last"},
		},
	}.Bytes()
	parts, ok := Split(data, testSpare)
	if !ok {
		t.Fatal("a well formed archive was not split")
	}
	want := []string{"stub", "file list", `member "index.php"`, `member "src/packed.php"`, `member "empty.php"`, `member "a\n\"b"`, "signature"}
	if got := labels(parts); !slices.Equal(got, want) {
		t.Fatalf("parts = %q, want %q", got, want)
	}
	checkCovers(t, data, parts)
	for i, content := range map[int]string{0: phartest.Stub, 2: "<?php echo 1;", 3: strings.Repeat("<?php echo 2;", 50), 4: "", 5: "last"} {
		if got := string(parts[i].Content(data)); got != content {
			t.Errorf("%s = %q, want %q", parts[i].Label, got, content)
		}
	}
	list := string(parts[1].Content(data))
	for _, text := range []string{"tool.phar", "archive metadata", "member metadata"} {
		if !strings.Contains(list, text) {
			t.Errorf("the file list does not hold %q", text)
		}
	}
}

func TestSplitAcceptsUnsignedArchive(t *testing.T) {
	data := phartest.Archive{Unsigned: true, Members: []phartest.Member{{Name: "a", Data: "1"}}}.Bytes()
	parts, ok := Split(data, testSpare)
	if !ok {
		t.Fatal("not split")
	}
	checkCovers(t, data, parts)
}

// The packed bytes are fixed, as Go cannot write bzip2.
func TestSplitUnpacksBzip2(t *testing.T) {
	packed, err := base64.StdEncoding.DecodeString("QlpoOTFBWSZTWer7x1MAADGZgEAAIAyKQMAAIABQgBgFKoaG02TCdk8JonpNk0TZPiYJhOC7kinChIdX3jqY")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Repeat("<?php echo 1;", 20)
	m := phartest.Member{Name: "a", Data: text, Flags: flagBzip2, Stored: packed}
	parts, ok := Split(phartest.Archive{Members: []phartest.Member{m}}.Bytes(), testSpare)
	if !ok || string(parts[2].Unpacked) != text {
		t.Fatalf("split = %v, %q", ok, labels(parts))
	}
}

// Every way a list can lie has the archive scanned as one piece too.
func TestSplitRefusesForgedArchives(t *testing.T) {
	code := "<?php system($_GET['c']);"
	good := phartest.Member{Name: "a.php", Data: code}
	packed := phartest.Member{Name: "b.php", Data: code, Gzip: true}
	with := func(m phartest.Member, change func(*phartest.Member)) []phartest.Member {
		change(&m)
		return []phartest.Member{good, m}
	}
	stub := func(s string) []byte { return phartest.Archive{Stub: s, Members: []phartest.Member{good}}.Bytes() }
	plain := phartest.Archive{Members: []phartest.Member{good}}.Bytes()
	if _, ok := Split(plain, testSpare); !ok {
		t.Fatal("the sound archive the cases start from is not split")
	}
	zeros := strings.Repeat("\x00", testSpare+testSpare/2)

	cases := map[string][]byte{
		"empty":                       nil,
		"no list":                     []byte(phartest.Stub),
		"truncated":                   plain[:len(plain)-9],
		"bytes appended":              append(slices.Clone(plain), code...),
		"no members":                  phartest.Archive{}.Bytes(),
		"member missing":              phartest.Archive{Members: []phartest.Member{good}, CountDelta: 1}.Bytes(),
		"member not listed":           phartest.Archive{Members: []phartest.Member{good, good}, CountDelta: -1}.Bytes(),
		"bytes before the signature":  phartest.Archive{Members: []phartest.Member{good}, Extra: code}.Bytes(),
		"bytes after the last member": phartest.Archive{Members: []phartest.Member{good}, Extra: code, Unsigned: true}.Bytes(),
		"no name":                     phartest.Archive{Members: with(good, func(m *phartest.Member) { m.Name = "" })}.Bytes(),
		"size too small":              phartest.Archive{Members: with(good, func(m *phartest.Member) { m.SizeDelta = -1 })}.Bytes(),
		"members overlap":             phartest.Archive{Members: with(good, func(m *phartest.Member) { m.StoredDelta, m.SizeDelta = -5, -5 })}.Bytes(),
		"member past the end":         phartest.Archive{Members: with(good, func(m *phartest.Member) { m.StoredDelta, m.SizeDelta = 1<<30, 1<<30 })}.Bytes(),
		"negative size":               phartest.Archive{Members: with(good, func(m *phartest.Member) { m.StoredDelta, m.SizeDelta = -1000, -1000 })}.Bytes(),
		"wrong checksum":              phartest.Archive{Members: with(good, func(m *phartest.Member) { m.BadSum = true })}.Bytes(),
		"plain code marked as packed": phartest.Archive{Members: with(good, func(m *phartest.Member) { m.Flags = flagGzip })}.Bytes(),
		"plain code marked as bzip2":  phartest.Archive{Members: with(good, func(m *phartest.Member) { m.Flags = flagBzip2 })}.Bytes(),
		"both packings":               phartest.Archive{Members: with(packed, func(m *phartest.Member) { m.Flags = flagBzip2 })}.Bytes(),
		"packed, wrong size":          phartest.Archive{Members: with(packed, func(m *phartest.Member) { m.SizeDelta = -1 })}.Bytes(),
		"packed, wrong checksum":      phartest.Archive{Members: with(packed, func(m *phartest.Member) { m.BadSum = true })}.Bytes(),
		"code after the packed data":  phartest.Archive{Members: with(packed, func(m *phartest.Member) { m.Stored = append(phartest.Deflate(code), code...) })}.Bytes(),
		"packed data cut short":       phartest.Archive{Members: with(packed, func(m *phartest.Member) { m.Stored = phartest.Deflate(code)[:9] })}.Bytes(),
		"unpacks past the budget":     phartest.Archive{Members: []phartest.Member{{Name: "a", Data: zeros, Gzip: true}}}.Bytes(),
		"unpacks past its size":       phartest.Archive{Members: []phartest.Member{{Name: "a", Data: "1", Stored: phartest.Deflate(zeros), Flags: flagGzip}}}.Bytes(),
		"budget shared by members": phartest.Archive{Members: []phartest.Member{
			{Name: "a", Data: zeros[:testSpare*3/4], Gzip: true}, {Name: "b", Data: zeros[:testSpare*3/4], Gzip: true}}}.Bytes(),
		"too many members": phartest.Archive{Members: numbered(MaxMembers + 1)}.Bytes(),

		// PHP runs past the halt token in all of these.
		"token in a comment":       stub("<?php /* __HALT_COMPILER(); ?>\n"),
		"token in a line comment":  stub("<?php # __HALT_COMPILER(); \n"),
		"token in a string":        stub("<?php $a = '__HALT_COMPILER(); ?>\n"),
		"token in a double string": stub("<?php $a = \"__HALT_COMPILER(); ?>\n"),
		"token in a heredoc":       stub("<?php $a = <<<X\n__HALT_COMPILER(); ?>\n"),
		"token as a method":        stub("<?php $a->__HALT_COMPILER(); ?>\n"),
		"token ends another name":  stub("<?php my__HALT_COMPILER(); ?>\n"),
		"token outside PHP":        stub("<?php ?> __HALT_COMPILER(); ?>\n"),
		"very long stub":           stub("<?php /*" + strings.Repeat("x", maxStub) + "*/ __HALT_COMPILER(); ?>\n"),
		"token before PHP":         stub("__HALT_COMPILER(); ?>\n"),
		"second token":             stub("<?php /* __HALT_COMPILER(); */ system($_GET['c']); __HALT_COMPILER(); ?>\n"),
		// Something else runs or shows these.
		"web page first":     stub("<html><?php __HALT_COMPILER(); ?>\n"),
		"shell script first": stub("#!/bin/sh\n<?php __HALT_COMPILER(); ?>\n"),
	}
	for name, data := range cases {
		if parts, ok := Split(data, testSpare); ok {
			t.Errorf("%s: %d parts pass for all of it", name, len(parts))
		}
	}
}

func TestSplitStopsWhenOutOfTime(t *testing.T) {
	data := phartest.Archive{Members: []phartest.Member{{Name: "a", Data: "1", Gzip: true}}}.Bytes()
	if _, ok := Split(data, testSpare); !ok {
		t.Fatal("not split in time")
	}
	if _, ok := split(data, testSpare, time.Now().Add(-time.Second)); ok {
		t.Fatal("split after its time was up")
	}
}

// One read of a packed member can take longer than all the time there is.
func TestSplitStopsWithinOneRead(t *testing.T) {
	data := phartest.Archive{Unsigned: true, Members: []phartest.Member{
		{Name: "a", Data: "1", Gzip: true},
		{Name: "slow", Data: "x", Flags: 0x1000, Stored: phartest.SlowDeflate(32 << 20)},
	}}.Bytes()
	split(data, testSpare, time.Now().Add(-time.Second)) // Not timed: the first pass brings data into the cache.
	const limit = 50 * time.Millisecond
	start := time.Now()
	parts, ok := split(data, testSpare, start.Add(limit))
	if took := time.Since(start); ok || len(parts) < 3 || took > limit+500*time.Millisecond {
		t.Fatalf("%d parts, complete = %v, after %v", len(parts), ok, took)
	}
}

// emptyBlocks is deflate data for nothing: stored blocks of no bytes, with an
// empty block of fixed codes before each third one. That makes 16 bytes, so a
// check tied to the position in the data can be stepped over all the way.
var emptyBlocks = []byte{
	0x00, 0x00, 0x00, 0xff, 0xff,
	0x00, 0x00, 0x00, 0xff, 0xff,
	0x02, 0x00, 0x00, 0x00, 0xff, 0xff,
}

func TestPackedDataEndsAtTheDeadline(t *testing.T) {
	// An empty bzip2 stream. The decoder takes any number of them in a row.
	emptyBzip2 := []byte("BZh9\x17\x72\x45\x38\x50\x90\x00\x00\x00\x00")
	for shift := range 16 {
		packed := append(bytes.Repeat(emptyBlocks, 1<<12), make([]byte, shift)...)
		src := &source{r: bytes.NewReader(packed), deadline: time.Now().Add(-time.Second)}
		if _, err := io.Copy(io.Discard, flate.NewReader(src)); !errors.Is(err, errTime) {
			t.Errorf("deflate, %d more bytes: %v with %d of %d bytes left", shift, err, src.r.Len(), len(packed))
		}
	}
	src := &source{r: bytes.NewReader(bytes.Repeat(emptyBzip2, 1<<12)), deadline: time.Now().Add(-time.Second)}
	if _, err := io.Copy(io.Discard, bzip2.NewReader(src)); !errors.Is(err, errTime) {
		t.Errorf("bzip2: %v with %d bytes left", err, src.r.Len())
	}
}

// Within the time, blocks of any kind unpack to what they hold.
func TestSplitUnpacksStoredBlocks(t *testing.T) {
	want := strings.Repeat("<?php echo 'packed';\n", 10_000)
	stored := bytes.NewBuffer(bytes.Repeat(emptyBlocks, 1<<12))
	w, err := flate.NewWriter(stored, flate.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(w, want); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	data := phartest.Archive{Members: []phartest.Member{{Name: "a", Data: want, Flags: 0x1000, Stored: stored.Bytes()}}}.Bytes()
	parts, ok := Split(data, testSpare)
	if !ok || string(parts[2].Unpacked) != want {
		t.Fatalf("complete = %v, parts %q", ok, labels(parts))
	}
}

func TestCandidateNeedsANameThatPHPRuns(t *testing.T) {
	member := []phartest.Member{{Name: "a", Data: "1"}}
	data := phartest.Archive{Members: member}.Bytes()
	tool := phartest.Archive{Stub: "#!/usr/bin/env php\n" + phartest.Stub, Members: member}.Bytes()
	for name, want := range map[string]bool{
		"tool.phar": true, "TOOL.PHAR": true, "x.php": true, ".php": true, "x.phtml": true,
		"x.html": false, "x.js": false, "x.gif": false, "x.sh": false, "x.zip": false, "x": false, "": false,
	} {
		if got := Candidate(name, data); got != want {
			t.Errorf("Candidate(%q) = %v, want %v", name, got, want)
		}
	}
	if !Candidate("bin/tool", tool) {
		t.Error("a command line tool without an extension is no candidate")
	}
	if Candidate("tool.phar", []byte("<?php echo 1;")) {
		t.Error("a script without a halt token is a candidate")
	}
}

func TestSplitCorpusArchives(t *testing.T) {
	for sample, want := range map[string]bool{
		"vendored_phar/csv-tools.phar.b64": true,
		"phar_stub_shell/img.phar.b64":     true,
		"gif_phar_polyglot/avatar.gif.b64": false,
	} {
		text, err := os.ReadFile(filepath.Join("../attackcorpus/testdata/corpus/archive", sample))
		if err != nil {
			t.Fatal(err)
		}
		data, err := base64.StdEncoding.DecodeString(string(bytes.Join(bytes.Fields(text), nil)))
		if err != nil {
			t.Fatal(err)
		}
		parts, ok := Split(data, testSpare)
		if ok != want {
			t.Errorf("%s: split = %v, want %v", sample, ok, want)
		}
		if ok {
			checkCovers(t, data, parts)
		}
	}
}

// numbered returns n small members.
func numbered(n int) []phartest.Member {
	var members []phartest.Member
	for i := range n {
		members = append(members, phartest.Member{Name: "src/" + strconv.Itoa(i) + ".php", Data: "<?php echo 1;"})
	}
	return members
}

// Large tools bundle thousands of files.
func TestSplitAcceptsLargeTools(t *testing.T) {
	data := phartest.Archive{Members: numbered(MaxMembers)}.Bytes()
	parts, ok := Split(data, 0)
	if !ok || len(parts) != MaxMembers+3 {
		t.Fatalf("split = %v into %d parts", ok, len(parts))
	}
}

func TestSplitRequiresUnambiguousMemberNames(t *testing.T) {
	long := strings.Repeat("a", maxLabel)
	for _, names := range [][2]string{{"a", "a"}, {"a", "a\x00b"}, {"x" + long, "y" + long}} {
		data := phartest.Archive{Members: []phartest.Member{{Name: names[0], Data: "first"}, {Name: names[1], Data: "second"}}}.Bytes()
		if parts, ok := Split(data, testSpare); ok {
			t.Errorf("ambiguous labels %q", labels(parts))
		}
	}
	data := phartest.Archive{Members: []phartest.Member{{Name: long + "/tool.js", Data: "1"}}}.Bytes()
	if parts, ok := Split(data, testSpare); !ok || !strings.HasSuffix(parts[2].MemberName(), "/tool.js") || !ValidLabel(parts[2].Label) {
		t.Errorf("a long name: %v, %q", ok, labels(parts))
	}
}

// PHP opens these, so the code packed in them may not stay unseen.
func TestSplitShowsPackedCodeOfUnusualArchives(t *testing.T) {
	complete := []string{"version 1.0.0", "version 1.1.0", "version 1.2.0", "unknown archive flag", "unknown member flag", "padded to a megabyte"}
	for name, data := range phartest.Opened() {
		parts, ok := Split(data, testSpare)
		if ok != slices.Contains(complete, name) {
			t.Errorf("%s: complete = %v", name, ok)
		}
		shown := slices.ContainsFunc(parts, func(p Part) bool {
			return p.MemberName() == "b.txt" && bytes.Contains(p.Content(data), []byte("socket_connect"))
		})
		if !shown {
			t.Errorf("%s: the packed code is in none of %q", name, labels(parts))
		}
		for _, p := range parts {
			if !ValidLabel(p.Label) {
				t.Errorf("%s: invalid label %q", name, p.Label)
			}
		}
	}
}

// PHP opens a file with a sound tar header as a tar archive. A member cut in
// two in the native list can be one file there.
func TestSplitLeavesTarInOnePiece(t *testing.T) {
	data := phartest.TarInside("<?php echo 1; /* first half */", "echo 2; /* second half */")
	parts, ok := Split(data, testSpare)
	if ok || len(parts) != 4 {
		t.Fatalf("complete = %v, parts %q", ok, labels(parts))
	}
	data[150] ^= 1
	if _, ok := Split(data, testSpare); !ok {
		t.Fatal("without the tar checksum it has to be a sound native archive, so this proves nothing")
	}
}

func TestSplitRejectsInvalidDigest(t *testing.T) {
	data := phartest.Vendored(false)
	data[len(data)-9] ^= 1
	if _, ok := Split(data, testSpare); ok {
		t.Error("accepted a damaged archive signature")
	}
}

func TestSplitLimitsWorkBeforeMemberScans(t *testing.T) {
	large := strings.Repeat("x", 2<<20)
	data := phartest.Archive{Members: []phartest.Member{{Name: "data", Data: large, Gzip: true}}}.Bytes()
	parts, ok := Split(data, 1<<20)
	if ok {
		t.Error("one small archive could trigger a multi-megabyte member scan")
	}
	if got := len(parts[2].Unpacked); got != 1<<20+maxRatio*len(data) {
		t.Errorf("%d bytes unpacked, want all that the budget allows", got)
	}
}

// A fixed budget would judge a large tool as one piece again.
func TestScanBudgetGrowsWithWhatThePartsHold(t *testing.T) {
	data := make([]byte, 20<<20)
	small, large := []Part{{End: 32 << 10}}, []Part{{End: len(data)}}
	if s, l := scanBudget(data, small), scanBudget(data, large); s > 3*time.Second || l < time.Minute {
		t.Errorf("budgets %v and %v", s, l)
	}
	// The largest realtime snapshot, filled up to what the YAML scan unpacks.
	const snapshot = 32 << 10
	packed := []Part{{End: snapshot}, {Unpacked: make([]byte, UnpackLimit(snapshot, 256<<10))}}
	if got := scanBudget(data, packed); got < 8*time.Second || got > 10*time.Second {
		t.Errorf("a packed snapshot may take %v", got)
	}
}
