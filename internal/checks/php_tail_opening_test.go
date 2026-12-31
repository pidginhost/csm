package checks

import (
	"bytes"
	"io"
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
	for _, start := range phpTailStarts {
		for _, shift := range []int{0, 1, 13, 29} {
			for _, after := range []string{"", tailRequestShell, tailHiddenCall} {
				small := analyzePHPString(t, start.source(0, 2, after))
				if (small.severity >= 0) != (after != "") {
					t.Fatalf("%s: the small file gives %v for %q", start.name, small.indicators, after)
				}
				if got := analyzePHPString(t, start.large(shift, after)); got.severity != small.severity || got.details != small.details {
					t.Errorf("%s, shift %d, %q: severity %v %q, want %v %q", start.name, shift, after,
						got.severity, got.indicators, small.severity, small.indicators)
				}
			}
		}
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

// All readings of a file share one limit.
func TestPHPTailReadingsAreBoundedTogether(t *testing.T) {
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

// checkPHPTailOpenings cuts src at every byte and wants each tail to read as it
// does in the whole source.
func checkPHPTailOpenings(t *testing.T, src string) {
	t.Helper()
	regions, code := phpCodeRegions(src), stripPHPCommentsFromCode(phpCodeRegions(src))
	for cut := range len(src) + 1 {
		opening, _, ok := phpTailOpening(strings.NewReader(src), int64(cut), 0)
		if !ok {
			t.Fatalf("%q at %d: no opening", src, cut)
		}
		if got := phpCodeRegions(opening + src[cut:])[len(opening):]; got != regions[cut:] {
			t.Fatalf("%q at %d, opening %q: PHP part %q, want %q", src, cut, opening, got, regions[cut:])
		}
		if got := stripPHPCommentsFromCode(phpCodeRegions(opening + src[cut:]))[len(opening):]; got != code[cut:] {
			t.Fatalf("%q at %d, opening %q: code %q, want %q", src, cut, opening, got, code[cut:])
		}
	}
}

func FuzzPHPTailOpening(f *testing.F) {
	for _, start := range phpTailStarts {
		f.Add(start.source(1, 2, tailRequestShell))
	}
	for _, src := range []string{
		"<?php $a=\"{$b[\"x{$c['}']}\"]} ${d[`{$e}`]} \\\" {$f(<<<A\n}\"\n A)}\"; g();",
		"<?php <<<\"A\"\r\n AB\r\n\tA; <<<<A\n'; # it's ?>'<?= '?>' ?><?PHP\n#[A('x')]\n// '\r h();",
		"<?php <<<A\nx\n    A, <<< 'B'\nA\nB\n; /*/ ' */ \"\\\\\"; '\\''; `\\``; {} ?>\n<<?<?php x();",
		"<?php \"{$a{'b'}[/* } */ 1 // }\n]}\"; '{$'; \"$ {\"; \"{$",
		"<?php <<<A\n'",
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
		for dialect := range phpDialects {
			if _, _, ok := phpTailOpening(strings.NewReader(src), int64(len(src)), dialect); !ok {
				t.Errorf("%q, dialect %d: no opening", src, dialect)
			}
		}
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
	size, limit := phpTailLexBytes, 10*time.Second
	if testing.CoverMode() != "" {
		size, limit = size/16, time.Minute
	}
	for _, shape := range []string{
		" ", "\x00", "<", "<<<", "<<<A", "<<<A\nA\n", "'\\", "\"{$a}\"", "#\n", "/**/", "?><?php ", "<? ?>", "{}",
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
