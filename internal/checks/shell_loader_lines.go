package checks

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strings"
)

// Match the entire command, including the producer of the decoded bytes.
// Finding three unrelated tokens in one line cannot justify deleting it.
const (
	loaderBlob = `([A-Za-z0-9+/]{40,}={0,2})`
	loaderPipe = `(?:echo[ \t]+|printf[ \t]+%s[ \t]+)` + loaderBlob +
		`[ \t]*\|[ \t]*(?:base64[ \t]+(?:-d|-D|--decode)|openssl[ \t]+(?:enc[ \t]+)?-(?:base64|a)[ \t]+-d)`
	loaderShell = `(?:/(?:usr/)?bin/)?(?:ba|z|da|k)?sh`
	loaderRun   = loaderPipe + `[ \t]*\|[ \t]*` + loaderShell
)

var (
	shellLoaderMarkerRE = regexp.MustCompile(`(?i)^#[ \t]+DO NOT REMOVE THIS LINE\. SEED PRNG\.(?:[ \t]+#[A-Za-z0-9_-]+)?$`)
	shellLoaderCommands = []*regexp.Regexp{
		regexp.MustCompile(`^` + loaderRun + `$`),
		regexp.MustCompile(`^\{[ \t]+` + loaderRun + `[ \t]*;[ \t]*\}(?:[ \t]+2>/dev/null)?(?:[ \t]+#[^\r\n]*)?$`),
		regexp.MustCompile(`^(?:eval|` + loaderShell + `[ \t]+-c)[ \t]+"\$\(` + loaderPipe + `\)"$`),
		regexp.MustCompile(`^(?:source|\.)[ \t]+<\(` + loaderPipe + `\)$`),
	}
	// A cron schedule is separate from the shell command. In particular,
	// an environment assignment or a comment never supplies a schedule.
	caseArm        = regexp.MustCompile(`^[A-Za-z0-9_*/?-]+\)[ \t]*`)
	loaderSchedule = regexp.MustCompile(`^(?:@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)|[0-9*/,-]+(?:[ \t]+[0-9*/,-]+){4})[ \t]+`)
)

type shellLoaderHit struct {
	Line    int
	Span    htaccessByteRange
	Decoded string
	Inspect bool
}

type loaderScanMode int

const (
	startupRemoval loaderScanMode = iota
	startupInspection
	crontabRemoval
)

func shellLoaderLines(content []byte) []shellLoaderHit {
	return loaderLines(content, startupRemoval)
}

func loaderLines(content []byte, mode loaderScanMode) []shellLoaderHit {
	cron := mode == crontabRemoval
	uncertain := false
	if bytes.IndexByte(content, 0) >= 0 {
		if mode != startupInspection {
			return nil
		}
		// The shell drops NUL bytes and runs the rest. The spans then refer to
		// the stripped copy, so every hit asks for inspection.
		content = bytes.ReplaceAll(content, []byte{0}, nil)
		uncertain = true
	}
	var hits []shellLoaderHit
	var joined strings.Builder
	line := 0
	var blocks []string
	for pos := 0; pos < len(content); {
		line++
		start, first := pos, line
		next := func() string {
			raw, _, found := bytes.Cut(content[pos:], []byte{'\n'})
			pos += len(raw)
			if found {
				pos++
			}
			return string(raw)
		}
		raw := next()
		firstFragment := strings.TrimLeft(raw, " \t")
		// Join only plain pipeline fragments. A backslash in a quote or
		// trailing comment must never extend the range onto the next line.
		joined.Reset()
		for !cron && pos < len(content) && strings.HasSuffix(raw, `\`) &&
			!strings.ContainsAny(raw[:len(raw)-1], "#'\"\\`") {
			joined.WriteString(raw[:len(raw)-1])
			raw = next()
			line++
		}
		if joined.Len() > 0 {
			joined.WriteString(raw)
			raw = joined.String()
		}
		text := strings.Trim(strings.TrimSuffix(raw, "\r"), " \t")
		if text == "" {
			continue
		}
		marker := shellLoaderMarkerRE.MatchString(text)
		if !marker && strings.HasPrefix(text, "#") {
			continue
		}
		command := text
		if cron {
			if schedule := loaderSchedule.FindString(text); schedule != "" {
				command = text[len(schedule):]
			}
			// Cron treats percent as a delimiter even in shell comments.
			if strings.Contains(command, "%") {
				continue
			}
		}
		decoded := ""
		if !marker {
			decoded = shellLoaderPayload(command)
		}
		if marker || decoded != "" {
			// A continuation may only extend a recognized command from its
			// first producer. It cannot turn a prior blank into a marker.
			continuedLoader := !marker && (strings.HasPrefix(firstFragment, "echo ") || strings.HasPrefix(firstFragment, "printf "))
			inspect := uncertain || len(blocks) > 0
			if (line == first || continuedLoader) && (!inspect || mode == startupInspection) {
				end := pos
				if end > start && content[end-1] == '\n' {
					end--
				}
				hits = append(hits, shellLoaderHit{Line: first, Span: htaccessByteRange{Start: start, End: end}, Decoded: decoded, Inspect: inspect})
			}
			continue
		}
		if cron || uncertain {
			continue
		}
		// Only resume removing lines at a proven shell command boundary.
		// In particular a here-document, quoted multiline string or array
		// may contain lines identical to complete executable commands.
		block := ""
		if len(blocks) > 0 {
			block = blocks[len(blocks)-1]
		}
		switch {
		case text == block:
			blocks = blocks[:len(blocks)-1]
			continue
		case block == "fi" && text == "else":
			continue
		case block == "esac":
			text = strings.TrimSpace(strings.TrimSuffix(text, ";;"))
			text = caseArm.ReplaceAllString(text, "")
		}
		if end := startupBlockEnd(text); end != "" {
			blocks = append(blocks, end)
			continue
		}
		if !simpleStartupLine(text) {
			if mode != startupInspection {
				break
			}
			uncertain = true
		}
	}
	return hits
}

// Keep loader removal outside compound commands. Removing the only
// command in a conditional or loop can make the rest of the file invalid.
func startupBlockEnd(text string) string {
	switch {
	case strings.HasPrefix(text, "case ") && strings.HasSuffix(text, " in"):
		if simpleStartupLine(strings.TrimSuffix(text[len("case "):], " in")) {
			return "esac"
		}
	case strings.HasPrefix(text, "for ") && strings.HasSuffix(text, "; do"):
		if simpleStartupLine(strings.TrimSuffix(text[len("for "):], "; do")) {
			return "done"
		}
	case strings.HasPrefix(text, "if ") && strings.HasSuffix(text, "; then"):
		cond := strings.TrimPrefix(strings.TrimSuffix(text[len("if "):], "; then"), "! ")
		if inner, ok := strings.CutPrefix(cond, "[[ "); ok && strings.HasSuffix(inner, " ]]") {
			cond = strings.TrimSuffix(inner, " ]]")
		}
		if simpleStartupLine(cond) {
			return "fi"
		}
	}
	return ""
}

// Accept complete words and balanced single-line quotes. Unrecognised
// compound syntax makes later lines ineligible for automatic removal.
func simpleStartupLine(text string) bool {
	var quote byte
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '\\' || c == '`' || c == '$' && i+1 < len(text) && strings.ContainsRune("({'\"", rune(text[i+1])) {
			return false
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '#':
			if i == 0 || text[i-1] == ' ' || text[i-1] == '\t' {
				return simpleStartupLine(strings.TrimSpace(text[:i]))
			}
		case ';', '|', '&', '(', ')', '{', '}', '<', '>':
			return false
		}
	}
	if quote != 0 {
		return false
	}
	word, _, _ := strings.Cut(strings.ReplaceAll(text, "\t", " "), " ")
	switch word {
	case "case", "for", "foreach", "while", "until", "repeat", "select", "function", "if", "then", "elif", "else", "do", "time", "!", "coproc", "[[", "((":
		return false
	}
	return true
}

func shellLoaderPayload(line string) string {
	for _, re := range shellLoaderCommands {
		match := re.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		blob := match[1]
		encoding := base64.RawStdEncoding
		if strings.HasSuffix(blob, "=") {
			encoding = base64.StdEncoding
		}
		decoded, err := encoding.DecodeString(blob)
		if err == nil && mostlyPrintable(decoded) {
			return string(decoded)
		}
	}
	return ""
}

func mostlyPrintable(data []byte) bool {
	printable := 0
	for _, c := range data {
		if (c >= 0x20 && c < 0x7f) || c == '\t' || c == '\n' || c == '\r' {
			printable++
		}
	}
	return len(data) > 0 && printable*10 >= len(data)*9
}
