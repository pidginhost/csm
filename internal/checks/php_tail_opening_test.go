package checks

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

const (
	tailRequestShell = "eval(base64_decode($_POST['x'])); system($_POST['x']);\n"
	tailHiddenCall   = `call_user_func("\x65"."\x78"."\x65", 1);` + "\n"
)

// phpTailStart is a place in which the tail of a large file can start. line
// repeats between open and end and holds text that looks like a shell.
type phpTailStart struct{ name, open, line, end string }

var phpTailStarts = []phpTailStart{
	{"single quotes", "$s = '", "say \"hi; eval(base64_decode($_POST[1])); /* <?php $_GET[1]($_POST[2]);\n", "';\n"},
	{"double quotes", "$s = \"", "it's; eval(base64_decode(\\$_POST[1])); /* <?php \\$_GET[1](\\$_POST[2]);\n", "\";\n"},
	{"interpolation", "$s = \"{$a[", "'eval(base64_decode($_POST[1])); \" /*' .\n", "'k']}\";\n"},
	{"heredoc", "$s = <<<TXT\n", "it's \" /* ' eval(base64_decode(\\$_POST[1])); <?php \\$_GET[1](\\$_POST[2]);\n", "TXT;\n"},
	{"nowdoc", "$s = <<<'TXT'\n", "it's \" /* ' eval(base64_decode($_POST[1])); <?php $_GET[1]($_POST[2]);\n", "TXT;\n"},
	{"block comment", "/* ", "it's \" eval(base64_decode($_POST[1])); // <?php $_GET[1]($_POST[2]);\n", "*/\n"},
	{"line comment", "// ", "it's \" eval(base64_decode($_POST[1])); /* <?php $_GET[1]($_POST[2]); ", "\n"},
	{"inline HTML", "?>\n", "<p>it's \" eval(base64_decode($_POST[1])); /* $_GET[1]($_POST[2]);</p>\n", "<?php\n"},
	{"code", "", "$a[] = 'eval(base64_decode($_POST[1])); \" /* $_GET[1]($_POST[2]);';\n", ""},
}

// source is a PHP file of n fixed bytes and lines of the start before after.
func (s phpTailStart) source(n, lines int, after string) string {
	return "<?php\n" + strings.Repeat(" ", n) + s.open + strings.Repeat(s.line, lines) + s.end + after
}

func (s phpTailStart) large(shift int, after string) string {
	return s.source(phpContentReadSize+shift, 2*phpContentTailSize/len(s.line), after)
}

func TestPHPTailIsJudgedWhereverItStarts(t *testing.T) {
	parallelWithoutCoverage(t)
	for _, start := range phpTailStarts {
		t.Run(start.name, func(t *testing.T) {
			parallelWithoutCoverage(t)
			for _, shift := range []int{0, 1, 13, 29} {
				for _, after := range []string{"", tailRequestShell, tailHiddenCall} {
					small := analyzePHPString(t, start.source(0, 2, after))
					if (small.severity >= 0) != (after != "") {
						t.Fatalf("the small file gives %v for %q", small.indicators, after)
					}
					if got := analyzePHPString(t, start.large(shift, after)); got.severity != small.severity || got.details != small.details {
						t.Errorf("shift %d, %q: severity %v %q, want %v %q", shift, after,
							got.severity, got.indicators, small.severity, small.indicators)
					}
				}
			}
		})
	}
}

// phpFilledFile is a file whose middle repeats one byte.
type phpFilledFile struct {
	start, end string
	fill       byte
	size, read int64
}

func (f *phpFilledFile) ReadAt(p []byte, off int64) (int, error) {
	n := int(min(int64(len(p)), max(0, f.size-off)))
	for i := range p[:n] {
		p[i] = f.fill
	}
	if off < int64(len(f.start)) {
		copy(p[:n], f.start[off:])
	}
	if from := f.size - int64(len(f.end)); off+int64(n) > from {
		copy(p[max(0, from-off):n], f.end[max(0, off-from):])
	}
	f.read += int64(n)
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// Nobody knows how the tail opens here. It must be reported, but the readings
// are guesses, and only a Critical finding can move the file.
func TestPHPTailBehindTheReadLimitStaysHigh(t *testing.T) {
	parallelWithoutCoverage(t)
	// Every guess reads this as the start of a comment.
	const junk = "*/ ?> ' ?> \" ?> <?php /*\n"
	for _, start := range append([]phpTailStart{{"built against every guess", "$s = <<<TXT\n", junk, "TXT;\n"}}, phpTailStarts...) {
		end := strings.Repeat(start.line, 2*phpContentTailSize/len(start.line)) + start.end + tailRequestShell
		file := &phpFilledFile{start: "<?php\n" + start.open, end: end, fill: ' ', size: 2 * phpTailLexBytes}
		got := analyzePHPContentReaderAt("", file, file.size)
		// The other rule for this shell reads comments too.
		found := slices.Contains(got.indicators, "eval() directly wrapping encoding/compression function")
		if !found || got.severity != alert.High || got.check != "suspicious_php_content" {
			t.Errorf("%s: severity %v, check %q, indicators %q", start.name, got.severity, got.check, got.indicators)
		}
		if limit := int64(phpContentReadSize + phpContentTailSize); file.read > limit {
			t.Errorf("%s: read %d bytes, want at most %d", start.name, file.read, limit)
		}
	}
	// A guess adds to what the head proves and does not lower it.
	file := &phpFilledFile{start: "<?php " + tailRequestShell, end: tailHiddenCall, fill: ' ', size: 2 * phpTailLexBytes}
	if got := analyzePHPContentReaderAt("", file, file.size); got.severity != alert.Critical {
		t.Errorf("shell in the head: %v %q", got.severity, got.indicators)
	}
}

// Servers do not agree on these openings. The tail must not hide in what one
// of them reads as text, and Critical needs all of them to see the shell.
func TestPHPTailIsReadAsEachServerDoes(t *testing.T) {
	parallelWithoutCoverage(t)
	for name, tc := range map[string]struct {
		open     string
		severity alert.Severity
	}{
		"text without short tags":        {"?><? ", alert.High},
		"comment with short tags":        {"?><? /* ?><?php ", alert.High},
		"no tag without short tags":      {"?><?php\f/* ?><?php ", alert.High},
		"code with and without them":     {"?><?xml version='1.0'?><?php ", alert.Critical},
		"string since PHP 8":             {"#['\n", alert.High},
		"attribute":                      {"#[A('x')]\n", alert.Critical},
		"string since PHP 7.3":           {"$s = <<<A\n A it's\nA;\n", alert.High},
		"heredoc until PHP 7.2":          {"f(<<<A\nx\nA, 1);\n", alert.High},
		"heredoc closed for all of them": {"$s = <<<A\n A its\nA;\n", alert.Critical},
		"all at once":                    {"#[' ?><? /* ?><?php $s = <<<A\n A it's\nA;\n", alert.High},
	} {
		src := "<?php\n" + tc.open + strings.Repeat(" ", phpContentReadSize+phpContentTailSize) + tailRequestShell
		got := analyzePHPString(t, src)
		// The other rule for this shell reads strings and comments too.
		found := slices.Contains(got.indicators, "eval() directly wrapping encoding/compression function")
		if !found || got.severity != tc.severity {
			t.Errorf("%s: %v %q, want %v", name, got.severity, got.indicators, tc.severity)
		}
	}
}

// Changing a setting can change the reading on either side of the cut.
// Each server has to see enough evidence in its own two windows.
func TestPHPLargeFileDialectAcrossWindows(t *testing.T) {
	parallelWithoutCoverage(t)
	const eval = "eval() directly wrapping encoding/compression function"
	for name, tc := range map[string]struct {
		head, before, tail string
		want               alert.Severity
	}{
		"short tag in tail":           {"", "?>", "<? " + tailRequestShell, alert.High},
		"short tag disabled in tail":  {"", "?>", "<? /* ?><?php " + tailRequestShell, alert.High},
		"hash comment in tail":        {"", "", "#[A] " + tailRequestShell, alert.High},
		"hash comment hides quote":    {"", "", "#['\n" + tailRequestShell, alert.High},
		"heredoc in tail":             {"", "", "$s = <<<A\n value\n A;\n" + tailRequestShell, alert.High},
		"indent before cut":           {"", "$s = <<<A\n value\n ", "A;\n" + tailRequestShell, alert.High},
		"cut through a closing label": {"", "$s = <<<ABC\n value\n A", "BC;\n" + tailRequestShell, alert.High},
		"closing label with suffix":   {"", "$s = <<<A\n", "A it's\nA;\n" + tailRequestShell, alert.High},
		"second change after cut":     {"", "#[' ?>", "<? /* ?><?php " + tailRequestShell, alert.High},
		"settings agree again":        {"", "?>", "<?xml version='1.0'?><?php #[A]\n" + tailRequestShell, alert.Critical},
		"only short tags in head":     {"?><? " + tailRequestShell + "?><?php ", "", "", alert.Critical},
		"only old PHP in head":        {"#['\n" + tailRequestShell, "", "", alert.High},
		"head evidence varies":        {"?><? " + tailHiddenCall + "?><?php ", "", "eval(base64_decode($s));", alert.High},
	} {
		t.Run(name, func(t *testing.T) {
			src := "<?php " + tc.head + strings.Repeat(" ", phpContentReadSize) + tc.before +
				tc.tail + strings.Repeat(" ", phpContentTailSize-len(tc.tail))
			got := analyzePHPString(t, src)
			if got.severity != tc.want || !slices.Contains(got.indicators, eval) {
				t.Fatalf("got %v %q, want %v including %q", got.severity, got.indicators, tc.want, eval)
			}
		})
	}
}

// Both windows were read, but the bytes that tell how the second one
// starts were unavailable. The scan must stay eligible for a retry.
type phpGapReadError struct {
	*strings.Reader
	err error
}

func (f phpGapReadError) ReadAt(buf []byte, off int64) (int, error) {
	if off >= phpContentReadSize && off < phpContentReadSize+phpLexChunk {
		return 0, f.err
	}
	return f.Reader.ReadAt(buf, off)
}

func TestPHPTailContextReadError(t *testing.T) {
	parallelWithoutCoverage(t)
	for _, readErr := range []error{io.ErrClosedPipe, io.EOF} {
		for _, end := range []string{"", tailRequestShell} {
			src := "<?php " + strings.Repeat(" ", phpContentReadSize+phpLexChunk+phpContentTailSize) + end
			file := phpGapReadError{strings.NewReader(src), readErr}
			got := analyzePHPContentReaderAt("", file, file.Size())
			if got.readOK || got.severity == alert.Critical || (got.severity == alert.High) != (end != "") {
				t.Errorf("error %v, end %q: readOK=%t, severity=%v, indicators=%q", readErr, end, got.readOK, got.severity, got.indicators)
			}
		}
	}
}

// A scan that sees two versions of the gap cannot use one for each
// dialect, even if the two individual readings happen to agree.
type changingPHPGap struct {
	*strings.Reader
	reads int
}

func (f *changingPHPGap) ReadAt(buf []byte, off int64) (int, error) {
	n, err := f.Reader.ReadAt(buf, off)
	if off == phpContentReadSize && n > 0 {
		f.reads++
		if f.reads > 1 {
			buf[0] = '\n'
		}
	}
	return n, err
}

func TestPHPTailChangedDuringScan(t *testing.T) {
	parallelWithoutCoverage(t)
	src := "<?php ?><? ?><?php " + strings.Repeat(" ", phpContentReadSize+phpContentTailSize) + tailRequestShell
	stable := strings.NewReader(src)
	got := analyzePHPContentReaderAt("", stable, stable.Size())
	if !got.readOK || got.severity != alert.Critical || got.digest != fmt.Sprintf("%x", sha256.Sum256([]byte(src))) {
		t.Errorf("stable: readOK=%t, severity=%v, digest=%q", got.readOK, got.severity, got.digest)
	}
	f := &changingPHPGap{Reader: strings.NewReader(src)}
	if got := analyzePHPContentReaderAt("", f, f.Size()); f.reads != 2 || got.readOK || got.severity != alert.High || got.digest != "" {
		t.Errorf("gap changed between %d reads: readOK=%t, severity=%v, digest=%q", f.reads, got.readOK, got.severity, got.digest)
	}
	for _, missing := range []int{1, phpContentTailSize, phpContentTailSize + 100} {
		r := strings.NewReader(src[:len(src)-missing])
		if got := analyzePHPContentReaderAt("", r, f.Size()); got.readOK || got.severity == alert.Critical {
			t.Errorf("short by %d: readOK=%t, severity=%v", missing, got.readOK, got.severity)
		}
	}
}

// PHP runs short tags unless the server turns them off. Padding must not
// spare a shell at the start of a file from the quarantine a small one gets.
func TestPHPPaddingKeepsShellInHeadCritical(t *testing.T) {
	const shell = "<? $_POST[0]($_POST[1]); ?>"
	want := analyzePHPString(t, shell)
	got := analyzePHPString(t, shell+strings.Repeat(" ", phpContentReadSize+phpContentTailSize))
	if want.severity != alert.Critical || got.severity != want.severity || !slices.Equal(got.indicators, want.indicators) {
		t.Errorf("padded: %v %q, small: %v %q", got.severity, got.indicators, want.severity, want.indicators)
	}
}

// Changing where the lexer batches ordinary bytes cannot move an
// indicator from the unscored gap into the tail.
func TestPHPTailIgnoresCodeBeforeWindow(t *testing.T) {
	parallelWithoutCoverage(t)
	const middle = "eval(base64_decode(0));"
	for _, shift := range []int{0, 5, 28, 63} {
		src := "<?php " + strings.Repeat(" ", phpContentReadSize+shift) + middle +
			strings.Repeat(" ", phpContentTailSize-len(tailHiddenCall)) + tailHiddenCall
		got := analyzePHPString(t, src)
		if got.severity != alert.High || !slices.Equal(got.indicators, []string{"call_user_func with obfuscated function names"}) {
			t.Errorf("shift %d: severity %v, indicators %q", shift, got.severity, got.indicators)
		}
	}
}

// Archive data may itself contain PHP examples. It does not prove that
// the containing file runs them. Similarly named methods are ordinary PHP.
func TestPHPTailAfterCompilerHalt(t *testing.T) {
	parallelWithoutCoverage(t)
	const halt = "__halt_compiler();"
	for name, tc := range map[string]struct {
		head, gap, tail string
		want            alert.Severity
	}{
		"head":                {halt, "", "", alert.High},
		"gap":                 {"", "__HALT_COMPILER /* archive */ ();", "", alert.High},
		"cut through keyword": {"", "__halt_", "compiler();", alert.High},
		"tail":                {"", "", halt, alert.High},
		"live head":           {tailRequestShell + halt, "", "", alert.Critical},
		"method":              {"", "$o->" + halt, "", alert.Critical},
		"variable":            {"", "$" + halt, "", alert.Critical},
		"string":              {"", "$x = '" + halt + "';", "", alert.Critical},
		"comment":             {"", "/*" + halt + "*/", "", alert.Critical},
	} {
		end := tc.tail + tailRequestShell
		src := "<?php " + tc.head + strings.Repeat(" ", phpContentReadSize) + tc.gap + end + strings.Repeat(" ", phpContentTailSize-len(end))
		if got := analyzePHPString(t, src); got.severity != tc.want {
			t.Errorf("%s: got %v %q, want %v", name, got.severity, got.indicators, tc.want)
		}
	}
}

func TestPHPTailReadLimitIncludesLookahead(t *testing.T) {
	parallelWithoutCoverage(t)
	file := &phpFilledFile{start: "<?php ?><? ?><?php ", end: tailRequestShell, fill: ' ', size: phpTailLexBytes/2 + phpContentTailSize}
	got := analyzePHPContentReaderAt("", file, file.size)
	if limit := int64(phpContentReadSize + phpContentTailSize + phpTailLexBytes); got.severity != alert.Critical || file.read > limit {
		t.Errorf("severity %v, read %d bytes, want Critical and at most %d", got.severity, file.read, limit)
	}
}

// All readings of a file share one limit.
func TestPHPTailReadingsAreBoundedTogether(t *testing.T) {
	parallelWithoutCoverage(t)
	file := &phpFilledFile{start: "<?php ?><? /* */ #[A] ?><?php ", end: tailRequestShell, fill: ' ', size: phpTailLexBytes * 3 / 4}
	got := analyzePHPContentReaderAt("", file, file.size)
	if limit := int64(phpContentReadSize + phpContentTailSize + phpTailLexBytes); got.severity != alert.High || file.read > limit {
		t.Errorf("severity %v, read %d bytes, want High and at most %d", got.severity, file.read, limit)
	}
}

func TestPHPTailOpeningGivesUp(t *testing.T) {
	pad := strings.Repeat(" ", phpContentTailSize)
	for name, src := range map[string]string{
		"nesting": "<?php $s = " + strings.Repeat(`"{$a[`, phpLexDepth) + pad,
		"label":   "<?php <<<" + strings.Repeat("A", phpLexLookahead) + "\n" + pad,
		"spaces":  "<?php <<<" + pad + pad,
	} {
		if _, _, ok := phpTailOpening(strings.NewReader(src), int64(len(src)), 0); ok {
			t.Errorf("%s: want no opening", name)
		}
	}
	if _, _, ok := phpTailOpening(strings.NewReader("<?php "), 7, 0); ok {
		t.Error("short file: want no opening")
	}
	src := "<?php $s = " + strings.Repeat(`"{$a[`, phpLexDepth) + strings.Repeat("1", 2*phpContentReadSize) +
		strings.Repeat(`]}"`, phpLexDepth) + ";" + tailRequestShell
	if got := analyzePHPString(t, src); got.severity != alert.High {
		t.Errorf("shell behind deep nesting: %v %q", got.severity, got.indicators)
	}
}

// Give the stream reader the same lookahead as the saved tail window.
func phpTailOpening(f io.ReaderAt, offset int64, dialect phpDialect) (string, phpDialect, bool) {
	var tail [phpLexLookahead]byte
	n, err := f.ReadAt(tail[:], offset)
	if err != nil && err != io.EOF {
		return "", 0, false
	}
	scan := phpTailScan{f: f, tail: string(tail[:n]), offset: offset}
	r, ok := scan.opening(dialect)
	return r.opening, r.seen, ok
}

// checkPHPTailOpenings cuts src at every byte and wants each tail to read as it
// does in the whole source.
func checkPHPTailOpenings(t *testing.T, src string) {
	t.Helper()
	for d := range phpDialects {
		regions := phpCodeRegions(d.view(src))
		code := stripPHPCommentsFromCode(regions)
		structure := stripPHPStringsFromCode(code)
		// The unrestricted reader tells us exactly which cut would
		// exceed the streaming stack. Every earlier cut must work.
		limit := len(src) + 1
		l := phpLexer{modes: []byte{phpModeHTML}, dialect: d}
		for i := 0; i < len(src); {
			token, _ := l.lexToken(src, i)
			l.advance(src, i, token)
			i += token.width
			if len(l.modes) > phpLexDepth {
				limit = i
				break
			}
		}
		for cut := range len(src) + 1 {
			scan := phpTailScan{f: strings.NewReader(src), offset: int64(cut), tail: src[cut:]}
			r, ok := scan.opening(d)
			if ok != (cut < limit) {
				t.Fatalf("%q at %d, dialect %d: opening ok=%t, depth limit reached at %d", src, cut, d, ok, limit)
			}
			if !ok {
				continue
			}
			opening := r.opening
			part := phpCodeRegions(d.view(opening + src[cut:]))
			plain := stripPHPCommentsFromCode(part)
			for j, pair := range [][2]string{{part, regions}, {plain, code}, {stripPHPStringsFromCode(plain), structure}} {
				if got, want := pair[0][len(opening):], pair[1][cut:]; got != want {
					t.Fatalf("%q at %d, dialect %d, opening %q, mask %d: %q, want %q", src, cut, d, opening, j, got, want)
				}
			}
		}
	}
}

func FuzzPHPTailOpening(f *testing.F) {
	for _, start := range phpTailStarts {
		f.Add(start.source(1, 2, tailRequestShell))
	}
	f.Add("<?php \"{$a" + strings.Repeat("{", phpLexDepth))
	for _, src := range []string{
		"<?php $a=\"{$b[\"x{$c['}']}\"]} ${d[`{$e}`]} \\\" {$f(<<<A\n}\"\n A)}\"; g();",
		"<?php <<<\"A\"\r\n AB\r\n\tA; <<<<A\n'; # it's ?>'<?= '?>' ?><?PHP\n#[A('x')]\n// '\r h();",
		"<?php <<<A\nx\n    A, <<< 'B'\nA\nB\n; /*/ ' */ \"\\\\\"; '\\''; `\\``; {} ?>\n<<?<?php x();",
		"<?php \"{$a{'b'}[/* } */ 1 // }\n]}\"; '{$'; \"$ {\"; \"{$",
		"<?php <<<A\n'",
		"<?php <<<PAGE\n{$a(function () { ?>it's }\nPAGE\n<? #[x] ?><?php return 1; })}\nPAGE; g();",
		"<?php <<<ABC\n   ABC;\nABC text\nABC;\n#['] ?><? /* ?><?php g();",
		"<?php <<<\xc3\x89\nit's\n\xc3\x89a '\n\xc3\x89; 1 <<<<<A\n'\nA; 1<<<<<<<B\n'; g();'",
		"<?php <<<A\n\\\n B {$a['\nA'][<<<B\n\\{$b[\"\nB\n\"]}\n B]}A ${c[<<<'A'\n{$x\nA]}\n A . '; g();'",
	} {
		f.Add(src)
	}
	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > 512 {
			return
		}
		checkPHPTailOpenings(t, src)
	})
}

// The lexer reads in chunks. No token may change where two chunks meet.
func TestPHPTailOpeningAcrossChunks(t *testing.T) {
	const text = "$a = \"it's {$b['\"']}\"; <<<AB\n ABC '\n  AB; /* ' */ // \"\n#[A] ?>'<?php\n"
	for shift := range len(text) {
		src := "<?php " + strings.Repeat(" ", phpLexChunk-shift) + text + strings.Repeat(" ", phpLexLookahead) + "'"
		opening, _, ok := phpTailOpening(strings.NewReader(src), int64(len(src)), 0)
		if !ok || opening != "<?php\n'" {
			t.Errorf("shift %d: opening %q, %t", shift, opening, ok)
		}
	}
}

// Every byte before the tail is read once, whatever a tenant writes there.
func TestPHPTailOpeningCostIsBounded(t *testing.T) {
	// With race detection CI needs about 9 seconds for the slowest shape. A
	// reader that keeps the chunks it has read takes about 10 seconds for any
	// shape on a machine twice as fast, so a limit of 20 could miss it.
	size, limit := phpTailLexBytes, 15*time.Second
	if testing.CoverMode() != "" {
		size, limit = size/16, time.Minute
	}
	for _, shape := range []string{
		" ", "\x00", "<", "<<<", "<<<A", "<<<A\nA\n", "'\\", "\"{$a}\"", "#\n", "/**/", "?><?php ", "<? ?>", "{}",
		"_", "__halt_compiler;", "<<<END\n  ENDmore\nEND;\n",
	} {
		src := bytes.Repeat([]byte(shape), size/len(shape))
		copy(src, "<?php ")
		start := time.Now()
		if _, _, ok := phpTailOpening(bytes.NewReader(src), int64(len(src)), 0); !ok {
			t.Errorf("%q: no opening", shape)
		}
		took := time.Since(start)
		t.Logf("%q: %v", shape, took)
		if took > limit {
			t.Errorf("%q: %v for %d bytes", shape, took, len(src))
		}
	}
}

// Text built against every guess can hide how the end of a large file reads.
// The check before admission must leave that file to the full one.
func TestQuarantineOfLargeFileBuiltAgainstGuesses(t *testing.T) {
	const junk = "*/ ?> ' ?> \" ?> <?php /*\n"
	for name, tail := range map[string]string{
		"request shell": tailRequestShell,
		"quoted names":  "$f = \"\\x65\".\"\\x78\".\"\\x65\"; call_user_func(\"\\x65\".\"\\x78\".\"\\x65\", base64_decode($_POST['x'])); `$_POST[0]`;\n",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			src := "<?php $s = <<<TXT\n" + strings.Repeat(junk, (phpContentReadSize+2*phpContentTailSize)/len(junk)) + "TXT;\n" + tail
			if got := analyzePHPString(t, src); got.severity != alert.Critical {
				t.Fatalf("scan: %v %q", got.severity, got.indicators)
			}
			f := responseFile(t, homes, "alice", "a.php", []byte(src))
			f.Check, f.DetectLogic = "obfuscated_php", ContentDetectionVersion()
			AutoQuarantineFiles(cfg, []alert.Finding{f})
			if _, err := os.Lstat(f.FilePath); !os.IsNotExist(err) {
				t.Errorf("file stayed in place: %v", err)
			}
		})
	}
}
