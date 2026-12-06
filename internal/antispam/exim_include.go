package antispam

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// EximIncludes holds the files a configuration includes in a way CSM can
// follow, keyed by their literal host paths. A missing file has empty content.
// EximIncludePaths lists the paths to read.
type EximIncludes map[string]Secret

// MaxEximConfigBytes bounds each configuration read and the combined size
// of the files it includes.
const MaxEximConfigBytes = 16 << 20

const eximSpace = " \t\r\n\v\f"

// followableIncludeRe matches an include CSM can follow. A macro name starts
// with an upper case letter, so no macro can rewrite a lower case path.
var followableIncludeRe = regexp.MustCompile(`^\.include_if_exists\s+(/[a-z0-9_./-]+)$`)

func followableInclude(line string) (string, bool) {
	m := followableIncludeRe.FindStringSubmatch(strings.Trim(line, eximSpace))
	if m == nil || path.Clean(m[1]) != m[1] {
		return "", false
	}
	return m[1], true
}

// EximIncludePaths lists the files conf includes in a way CSM can follow,
// for the caller to read into EximIncludes.
func EximIncludePaths(conf string) []string {
	var out []string
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(conf, "\n") {
		if p, ok := followableInclude(line); ok && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// includedMacros returns the definitions in a followed include, which may
// hold only comments and one-line macro definitions. Errors never repeat its
// text: cPanel's SRS include holds a secret.
func includedMacros(content string) ([]string, error) {
	var defs []string
	for raw := range strings.SplitSeq(content, "\n") {
		line := strings.Trim(raw, eximSpace)
		if strings.IndexByte(line, 0) >= 0 {
			return nil, fmt.Errorf("%w: included file contains a NUL", ErrUnverifiable)
		}
		if line == "" || line[0] == '#' {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || !macroNameRe.MatchString(strings.TrimRight(name, eximSpace)) || strings.HasSuffix(line, `\`) ||
			strings.Trim(value, eximSpace) != strings.TrimSpace(value) {
			return nil, fmt.Errorf("%w: included file holds more than one-line macro definitions", ErrUnverifiable)
		}
		defs = append(defs, line)
	}
	return defs, nil
}

// Exim preprocesses physical lines before joining them. Check that the
// definitions were read unconditionally and that preprocessing agrees with
// the logical lines the antispam checks inspect.
func checkIncludeContext(lines []eximLine) error {
	var macros []eximMacro
	depth := 0
	for _, line := range lines {
		if line.included {
			if depth != 0 {
				return fmt.Errorf("line %d: %w: included macro definitions are conditional", line.number, ErrUnverifiable)
			}
			if !validIncludedDefinition(line.text, macros) {
				return fmt.Errorf("line %d: %w: invalid included macro definition", line.number, ErrUnverifiable)
			}
		}
		if err := checkMacroLineShape(line, macros); err != nil {
			return fmt.Errorf("line %d: %w", line.number, err)
		}
		depth = eximConditionalDepth(line.text, depth)
		if _, err := recordEximMacro(line.text, depth, &macros); err != nil {
			return fmt.Errorf("line %d: %w", line.number, err)
		}
	}
	return nil
}

// A new macro cannot contain an earlier name. Redefinitions use == and
// retain the position of the original definition in the substitution order.
func validIncludedDefinition(line string, macros []eximMacro) bool {
	name, rhs, _ := strings.Cut(line, "=")
	name = strings.TrimRight(name, eximSpace)
	redefine := strings.HasPrefix(rhs, "=")
	for _, m := range macros {
		if name == m.name {
			return redefine
		}
		if strings.Contains(name, m.name) {
			return false
		}
	}
	return !redefine
}

func directiveWord(line string) string {
	if strings.HasPrefix(line, ".") {
		return strings.Fields(line)[0]
	}
	return ""
}

func checkMacroLineShape(line eximLine, macros []eximMacro) error {
	var joined strings.Builder
	continued := len(line.physical) > 1
	for i, physical := range line.physical {
		lines, err := expandPhysicalLine(physical, i == 0, macros)
		if err != nil {
			return err
		}
		if continued && (len(lines) != 1 || directiveWord(physical) != "") {
			return fmt.Errorf("%w: ambiguous continuation", ErrUnverifiable)
		}
		for _, expanded := range lines {
			expanded = strings.Trim(expanded, eximSpace)
			if expanded != physical {
				if directiveWord(expanded) != directiveWord(physical) || strings.HasPrefix(expanded, "#") ||
					strings.HasSuffix(expanded, `\`) != strings.HasSuffix(physical, `\`) {
					return fmt.Errorf("%w: a macro changes line preprocessing", ErrUnverifiable)
				}
				name, _, assignment := strings.Cut(expanded, "=")
				if assignment && macroNameRe.MatchString(strings.TrimSpace(name)) && !strings.HasPrefix(physical, name+"=") {
					return fmt.Errorf("%w: a macro generates a definition", ErrUnverifiable)
				}
			}
			if continued {
				joined.WriteString(strings.TrimSuffix(expanded, `\`))
			}
		}
	}
	if continued {
		// A name spanning a join would be substituted by the ACL checks even
		// though Exim never saw it on a physical line.
		lines, err := expandPhysicalLine(line.text, true, macros)
		if err != nil {
			return err
		}
		if len(lines) != 1 || lines[0] != strings.TrimSpace(joined.String()) {
			return fmt.Errorf("%w: macro expansion differs across a continuation", ErrUnverifiable)
		}
	}
	return nil
}
