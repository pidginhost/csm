package phptaint

import (
	"bytes"
	"regexp"
	"strings"
)

// sinkKeywords and sourceKeywords drive admission only. They are language
// constructs and library function names, never variable or file names.
var (
	sinkKeywords = [][]byte{
		[]byte("eval"), []byte("include"), []byte("require"),
		[]byte("assert"), []byte("create_function"),
	}
	sourceKeywords = [][]byte{
		[]byte("curl_exec"), []byte("curl_multi_getcontent"),
		[]byte("file_get_contents"), []byte("fopen"), []byte("fread"),
		[]byte("fgets"), []byte("stream_get_contents"), []byte("readfile"),
		[]byte("wp_remote_retrieve_body"), []byte("wp_remote_get"),
		[]byte("wp_remote_post"), []byte("wp_remote_request"),
		[]byte("wp_safe_remote_get"), []byte("wp_safe_remote_post"),
		[]byte("wp_safe_remote_request"),
		[]byte("fsockopen"), []byte("stream_socket_client"),
	}
	phpOpenTags = [][]byte{[]byte("<?php"), []byte("<?="), []byte("<?")}
)

// foldChunkBytes bounds the lowercased working copy containsAnyFold folds
// src into. Matching case-insensitively requires comparing against a
// lowercased view of the bytes somewhere; the previous implementation
// lowercased the entire file up front, which meant a full-size allocation
// and copy for every file scanned, paid even on the reject path -- the hot
// path for a daemon walking millions of files, most of which are not PHP at
// all. Folding a small fixed-size window at a time bounds that cost to a
// constant instead of MaxSourceBytes. 64KiB is also small enough that the
// compiler keeps the working buffer on the stack rather than the heap, so
// this costs zero allocations, not just a smaller one.
const foldChunkBytes = 64 << 10

// maxNeedleBytes is the longest literal in sinkKeywords, sourceKeywords, or
// phpOpenTags, computed rather than hand-maintained so a future longer
// keyword cannot silently undersize the window overlap below and reopen a
// false negative. Consecutive folded windows overlap by this many bytes
// minus one so a match straddling a window boundary is never missed.
var maxNeedleBytes = longestNeedle(sinkKeywords, sourceKeywords, phpOpenTags)

func longestNeedle(groups ...[][]byte) int {
	max := 0
	for _, group := range groups {
		for _, n := range group {
			if len(n) > max {
				max = len(n)
			}
		}
	}
	return max
}

// MayBePHPSource reports whether content could be PHP at all, judged only by
// the presence of an open tag. It exists for callers that must decide
// something about a file they cannot analyze in full -- an oversize file, say
// -- and would otherwise have to guess.
//
// It is deliberately weaker than IsCandidate: no sink or source keyword is
// required, because a caller holding only a prefix cannot conclude anything
// from their absence. Judging by content rather than by name or extension is
// the point; a scanner that decided what to examine from a path would be
// telling an attacker where to hide.
func MayBePHPSource(prefix []byte) bool {
	// PHP emits arbitrary bytes before its opening tag as inline HTML.
	// A NUL or binary header cannot rule out executable PHP later on.
	return containsAnyFold(prefix, phpOpenTags)
}

// IsCandidate is the cheap byte scan Analyze runs before parsing; content
// it rejects is StatusNotCandidate. No parser runs, so a caller that isolates
// Analyze in another process can apply it in its own process first and skip
// the round trip. It is intentionally over-inclusive; the AST pass decides
// whether a real flow exists. PHP
// function names and language constructs are case-insensitive (EVAL, Eval
// and eval all execute the same construct), so admission matches
// case-insensitively too, on pain of a false negative admitting less than
// the AST rules would. The open-tag check runs first so a file that never
// looks like PHP never pays for the sink/source keyword scans either.
func IsCandidate(src []byte) bool {
	if !MayBePHPSource(src) {
		return false
	}
	return containsAnyFold(src, sinkKeywords) && (containsAnyFold(src, sourceKeywords) || usesFileFunction(src))
}

// fileUse matches what PHP allows after the name of the file() builtin where
// it is called or imported under another name: an argument list, a comment,
// which can hide either, or "as" and an alias that ends the import entry.
var fileUse = regexp.MustCompile(`(?i)^[[:space:]]*(?:\(|#|/[/*]|` +
	`as(?:[[:space:]]*(?:#|/[/*])|[[:space:]]+[^[:space:];,#/?(]+[[:space:]]*(?:[;,#]|/[/*]|\?>)))`)

// phpWords are the words PHP allows next to another name. Any other two names
// in a row are a syntax error.
var phpWords = wordSet(`abstract and array as break callable case catch class clone const continue
	declare default die do echo else elseif empty enddeclare endfor endforeach endif endswitch endwhile
	enum eval exit extends final finally fn for foreach from function global goto if implements include
	include_once instanceof insteadof interface isset list match namespace new or print private protected
	public readonly require require_once return static switch throw trait try unset use var while xor yield`)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// usesFileFunction reports whether PHP can run src and find a call or import
// of file() in its code. The word is too common to admit a file on its own.
// "<?" opens PHP only where short tags are on, so both readings count.
func usesFileFunction(src []byte) bool {
	return namesFileFunction(src) && (codeUsesFile(src, true) || codeUsesFile(src, false))
}

// codeUsesFile walks the PHP tokens of src. PHP compiles a file before it runs
// any of it, so a syntax error anywhere means no call in it ever happens. The
// walk stops at syntax that PHP versions read differently or that nests code
// in a string, and lets the plain text search decide about the rest.
func codeUsesFile(src []byte, shortTags bool) bool {
	var before, prev []byte // the last two tokens
	found, constant := false, false
	i := afterOpenTag(src, 0, shortTags)
	for i < len(src) {
		start, c := i, src[i]
		rest := src[i:]
		i++
		switch {
		case c <= ' ': // PHP before 7.3 skips control characters
			continue
		case bytes.HasPrefix(rest, []byte("?>")):
			before, prev, constant = nil, nil, false
			i = afterOpenTag(src, i+1, shortTags)
			continue
		case bytes.HasPrefix(rest, []byte("#[")), bytes.HasPrefix(rest, []byte("<<<")):
			return found || bytes.EqualFold(prev, []byte("file")) || namesFileFunction(rest)
		case c == '#', bytes.HasPrefix(rest, []byte("//")):
			for i < len(src) && src[i] != '\n' && src[i] != '\r' && !bytes.HasPrefix(src[i:], []byte("?>")) {
				i++
			}
			continue
		case bytes.HasPrefix(rest, []byte("/*")):
			end := bytes.Index(rest[2:], []byte("*/"))
			if end < 0 {
				return found
			}
			i = start + 2 + end + 2
			continue
		case c == '\'' || c == '"' || c == '`':
			for ; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' {
					i++
				} else if c != '\'' && (bytes.HasPrefix(src[i:], []byte("{$")) || bytes.HasPrefix(src[i:], []byte("${"))) {
					return found || namesFileFunction(src[i:])
				}
			}
			if i >= len(src) {
				return false
			}
			i++
		case c == '$' || isNameByte(c): // a number takes a word that touches it, as in "1or"
			for i < len(src) && isNameByte(src[i]) {
				i++
			}
		}
		token := src[start:i]
		switch {
		case c == '(':
			found = found || bytes.EqualFold(prev, []byte("file"))
		case c == '=' || c == ';':
			constant = false
		case isWord(token):
			// The code ends here, unless this is only the name of a method.
			if bytes.EqualFold(token, []byte("__halt_compiler")) {
				return found || namesFileFunction(rest)
			}
			// Only a constant can have a type and a name in a row.
			if isWord(prev) && !constant && !phpWords[string(bytes.ToLower(prev))] && !phpWords[string(bytes.ToLower(token))] {
				return false
			}
			constant = constant || bytes.EqualFold(token, []byte("const"))
			if bytes.EqualFold(token, []byte("as")) && bytes.EqualFold(prev, []byte("file")) {
				found = found || bytes.EqualFold(before, []byte("function")) || string(before) == "," || string(before) == "\\"
			}
		}
		before, prev = prev, token
	}
	return found
}

func isWord(token []byte) bool {
	return len(token) > 0 && isNameByte(token[0]) && (token[0] < '0' || token[0] > '9')
}

// afterOpenTag returns the offset of the first code byte at or after i.
func afterOpenTag(src []byte, i int, shortTags bool) int {
	for i < len(src) {
		tag := bytes.Index(src[i:], []byte("<?"))
		if tag < 0 {
			break
		}
		i += tag + len("<?")
		rest := src[i:]
		switch {
		case len(rest) > 0 && rest[0] == '=':
			return i + 1
		case len(rest) > 3 && bytes.EqualFold(rest[:3], []byte("php")) && bytes.IndexByte([]byte(" \t\r\n"), rest[3]) >= 0:
			return i + 3
		case shortTags:
			return i
		}
	}
	return len(src)
}

// namesFileFunction is the plain text search: it reads no syntax, so a comment
// or a string can match too.
func namesFileFunction(src []byte) bool {
	const size = len("file")
	for i := 0; i+size < len(src); i++ {
		if lowerASCII(src[i]) != 'f' || lowerASCII(src[i+1]) != 'i' ||
			lowerASCII(src[i+2]) != 'l' || lowerASCII(src[i+3]) != 'e' {
			continue
		}
		if i > 0 && (src[i-1] == '$' || isNameByte(src[i-1])) {
			continue
		}
		if fileUse.Match(src[i+size:]) {
			return true
		}
	}
	return false
}

func isNameByte(b byte) bool {
	return b == '_' || b >= 0x80 || '0' <= b && b <= '9' || 'a' <= lowerASCII(b) && lowerASCII(b) <= 'z'
}

// containsAnyFold reports whether any needle occurs in hay under ASCII case
// folding. It folds hay one bounded window at a time into a stack-local
// buffer -- never allocating a lowercased copy of the whole input -- and
// runs the standard library's optimized bytes.Contains against each folded
// window, so search speed stays close to a plain bytes.Contains scan.
// Windows overlap by maxNeedleBytes-1 bytes so a needle split across a
// window boundary still lands whole inside the next window.
func containsAnyFold(hay []byte, needles [][]byte) bool {
	if len(hay) == 0 {
		return false
	}
	overlap := maxNeedleBytes - 1
	step := foldChunkBytes - overlap
	var buf [foldChunkBytes]byte
	for start := 0; start < len(hay); start += step {
		end := start + foldChunkBytes
		if end > len(hay) {
			end = len(hay)
		}
		window := hay[start:end]
		folded := buf[:len(window)]
		for i, b := range window {
			folded[i] = lowerASCII(b)
		}
		for _, n := range needles {
			if bytes.Contains(folded, n) {
				return true
			}
		}
		if end == len(hay) {
			break
		}
	}
	return false
}

func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}
