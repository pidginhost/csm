package checks

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// A running Apache rejects recursive includes. The audit still bounds descent
// so a changed-on-disk configuration cannot recurse forever before the next
// config test or reload notices the error.
const apacheIncludeMaxDepth = 32

// apacheConfigLine is one line of an assembled Apache configuration, tagged
// with its source so findings can name the file that set a directive. Line
// is the first physical line of the directive in File, one-based.
// ServerRoot is the read-time ServerRoot when the line is reached, or ""
// when it is unknown. It anchors Include, which httpd runs while reading;
// other relative paths use apacheAssembly.ServerRoot.
type apacheConfigLine struct {
	File       string
	Text       string
	Line       int
	ServerRoot string
	// unwind counts sections left open at file boundaries after this line.
	// Nested includes can end on the same line in the flattened tree.
	unwind int
	// lostScope marks a line read after a section that could not be
	// tracked: its scope and condition are unknown.
	lostScope bool
}

var apacheConditionalContainers = map[string]bool{
	"if":          true,
	"else":        true,
	"elseif":      true,
	"ifmodule":    true,
	"ifdefine":    true,
	"ifversion":   true,
	"iffile":      true,
	"ifsection":   true,
	"ifdirective": true,
}

// assembleApacheConfig reads path and splices Include and IncludeOptional
// targets at the directive position. Apache applies later directives over
// earlier ones, so appending snippets would invert precedence.
func assembleApacheConfig(path string) []apacheConfigLine {
	lines, _ := assembleApacheConfigWithStatus(path)
	return lines
}

func assembleApacheConfigWithStatus(path string) ([]apacheConfigLine, bool) {
	got := assembleApacheConfigDetailed(path)
	return got.Lines, len(got.Issues) == 0
}

// apacheAssembly is an assembled Apache configuration. ServerRoot is the
// root in force once reading has finished, "" when unknown. httpd resolves
// DocumentRoot and other non-Include paths after reading, against this
// root, so a later ServerRoot line still applies to an earlier DocumentRoot.
type apacheAssembly struct {
	// File is the main configuration file.
	File       string
	Lines      []apacheConfigLine
	ServerRoot string
	Issues     []webConfigIssue
}

// assembleApacheConfigDetailed is assembleApacheConfig plus every include,
// read and parse problem found.
func assembleApacheConfigDetailed(path string) apacheAssembly {
	return assembleApacheConfigFrom(auditWebConfigInput{}, path)
}

// assembleApacheConfigFrom is assembleApacheConfigDetailed reading through in.
func assembleApacheConfigFrom(in webConfigInput, path string) apacheAssembly {
	assembler := apacheConfigAssembler{in: in, activePaths: make(map[string]bool)}
	lines := assembler.appendPath(nil, path, false, 0, nil)
	return apacheAssembly{File: path, Lines: lines, ServerRoot: assembler.serverRoot, Issues: assembler.issues}
}

// defaultApacheServerRoot covers the compiled-in layouts used by supported
// distributions when the main file does not set ServerRoot.
func defaultApacheServerRoot(path string) string {
	dir := filepath.Dir(path)
	if strings.EqualFold(filepath.Base(path), "httpd.conf") &&
		strings.EqualFold(filepath.Base(dir), "conf") {
		return filepath.Dir(dir)
	}
	return dir
}

type apacheConfigAssembler struct {
	in         webConfigInput
	serverRoot string
	// rootDepth is the section depth that set serverRoot; closing that
	// section leaves the base unknown.
	rootDepth int
	// lostScope is set once a section could not be tracked; no later
	// ServerRoot can be placed in or out of it.
	lostScope   bool
	activePaths map[string]bool
	// containers holds open section tags: Text is the name.
	containers []apacheConfigLine
	issues     []webConfigIssue
}

func (a *apacheConfigAssembler) forgetRoot() {
	a.serverRoot, a.rootDepth = "", 0
}

// includeIssue records a problem with target, blamed on the including directive
// inc when there is one and on the file itself otherwise.
func (a *apacheConfigAssembler) includeIssue(inc *apacheConfigLine, target, reason string) {
	// An unread part of the tree may itself set ServerRoot.
	a.forgetRoot()
	if inc == nil {
		inc = &apacheConfigLine{File: target}
	}
	a.lineIssue(*inc, target, reason)
}

// lineIssue records a problem in the directive at line itself.
func (a *apacheConfigAssembler) lineIssue(line apacheConfigLine, target, reason string) {
	a.issues = append(a.issues, webConfigIssue{File: line.File, Line: line.Line, Target: target, Reason: reason})
}

func (a *apacheConfigAssembler) appendPath(dst []apacheConfigLine, path string, optional bool, depth int, inc *apacheConfigLine) []apacheConfigLine {
	if depth > apacheIncludeMaxDepth {
		a.includeIssue(inc, path, "include depth exceeded")
		return dst
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		a.includeIssue(inc, path, err.Error())
		return dst
	}
	if depth == 0 {
		a.serverRoot = defaultApacheServerRoot(abs)
	}
	if a.activePaths[abs] {
		a.includeIssue(inc, path, "include cycle")
		return dst
	}
	a.activePaths[abs] = true
	defer delete(a.activePaths, abs)

	info, statErr := a.in.Stat(path)
	if reason := webConfigFailure(statErr, ""); reason != "" {
		// A second lookup could see a different file than the refused one.
		a.includeIssue(inc, path, reason)
		return dst
	}
	if statErr == nil && info.IsDir() {
		// An unreadable directory is not an empty one.
		entries, readErr := a.in.ReadDir(path)
		if readErr != nil {
			a.includeIssue(inc, path, webConfigFailure(readErr, "include directory unreadable"))
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			dst = a.appendPath(dst, filepath.Join(path, entry.Name()), false, depth+1, inc)
			if readErr != nil {
				// An omitted entry could follow any of the known ones.
				a.forgetRoot()
			}
		}
		return dst
	}

	data, err := a.in.ReadFile(path)
	if err != nil {
		if !optional || !errors.Is(err, os.ErrNotExist) {
			a.includeIssue(inc, path, webConfigFailure(err, "unreadable: "+err.Error()))
		}
		return dst
	}

	lines := strings.SplitAfter(string(data), "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}

	// httpd balances sections separately in each file. Inherit the
	// caller's context but never let a snippet close or extend it.
	base, lostScope := len(a.containers), a.lostScope
	continued, open, start := "", false, 0
	for i, physical := range lines {
		if !open {
			start = i
		}
		line, continues := apacheContinuationPrefix(continued + physical)
		if continues && i < len(lines)-1 {
			continued, open = line, true
			continue
		}
		continued, open = "", false
		current := apacheConfigLine{File: path, Text: line, Line: start + 1, ServerRoot: a.serverRoot, lostScope: a.lostScope}

		// Section handlers discard their suffix before reading arguments;
		// quotes in that ignored text must not invalidate the whole tree.
		if tag, isContainer, tagValid := parseApacheContainerTag(line); isContainer {
			switch {
			case !tagValid:
				a.lineIssue(current, "", "malformed container tag")
				a.forgetRoot()
				a.lostScope = true
			case apacheArgumentHasVariable(tag.name):
				a.lineIssue(current, "", "variable-dependent directive")
				a.forgetRoot()
				a.lostScope = true
			case tag.closing:
				last := len(a.containers) - 1
				if last < base || !strings.EqualFold(a.containers[last].Text, tag.name) {
					a.lineIssue(current, "", "mismatched container")
					a.forgetRoot()
				} else {
					a.containers = a.containers[:last]
					if a.rootDepth > len(a.containers) {
						a.forgetRoot()
					}
				}
			default:
				a.containers = append(a.containers, apacheConfigLine{File: path, Text: tag.name, Line: current.Line})
			}
			dst = append(dst, current)
			continue
		}

		fields, valid := parseApacheDirectiveFields(stripApacheComment(line))
		if !valid {
			a.lineIssue(current, "", "malformed directive")
			// Parsing retains completed fields before an unterminated quote.
			if len(fields) == 0 || apacheArgumentHasVariable(fields[0]) || strings.EqualFold(fields[0], "ServerRoot") ||
				strings.EqualFold(fields[0], "Include") || strings.EqualFold(fields[0], "IncludeOptional") {
				a.forgetRoot()
			}
			dst = append(dst, current)
			continue
		}
		if len(fields) == 0 {
			dst = append(dst, current)
			continue
		}
		// Apache expands Define and process environment variables before it
		// reads the directive name. An unresolved name could be an Include.
		if apacheArgumentHasVariable(fields[0]) {
			a.lineIssue(current, "", "variable-dependent directive")
			// The name may expand to ServerRoot.
			a.forgetRoot()
		}

		switch {
		case strings.EqualFold(fields[0], "ServerRoot"):
			a.setServerRoot(current, fields[1:])
			dst = append(dst, current)
		case strings.EqualFold(fields[0], "Include"), strings.EqualFold(fields[0], "IncludeOptional"):
			optionalInclude := strings.EqualFold(fields[0], "IncludeOptional")
			target := strings.Join(fields[1:], " ")
			switch {
			case len(fields) != 2 || fields[1] == "":
				a.includeIssue(&current, target, "malformed include")
				continue
			case apacheArgumentHasVariable(fields[1]):
				a.includeIssue(&current, target, "variable-dependent include")
				continue
			case !filepath.IsAbs(target) && a.serverRoot == "":
				a.includeIssue(&current, target, "include base unknown")
				continue
			}
			target = apacheIncludeTarget(target, a.serverRoot)
			paths, globbed, globErr := expandApacheInclude(a.in, target)
			expanded := globErr == nil
			switch {
			case !expanded:
				reason := "include directory unreadable"
				if _, err := matchWebConfigGlob(target, ""); err != nil {
					reason = "invalid include pattern"
				}
				a.includeIssue(&current, target, webConfigFailure(globErr, reason))
			case !optionalInclude && len(paths) == 0:
				a.includeIssue(&current, target, "no include match")
			}
			// A file a glob found must be read; only an absent literal
			// IncludeOptional target may be missing.
			for _, included := range paths {
				dst = a.appendPath(dst, included, optionalInclude && !globbed, depth+1, &current)
				if !expanded {
					a.forgetRoot()
				}
			}
		default:
			dst = append(dst, current)
		}
	}
	if unclosed := a.containers[base:]; len(unclosed) != 0 {
		for _, open := range unclosed {
			a.lineIssue(open, "", "unclosed container")
		}
		dst[len(dst)-1].unwind += len(unclosed)
		a.containers = a.containers[:base]
		if a.rootDepth > base {
			a.forgetRoot()
		}
	}
	a.lostScope = lostScope
	return dst
}

// A value set inside a section is certain only while reading that section.
func (a *apacheConfigAssembler) setServerRoot(line apacheConfigLine, args []string) {
	target := strings.Join(args, " ")
	switch {
	case len(args) != 1 || args[0] == "" || apacheArgumentHasVariable(args[0]):
		a.lineIssue(line, target, "invalid ServerRoot")
		a.serverRoot = ""
	case filepath.IsAbs(args[0]):
		a.serverRoot = filepath.Clean(args[0])
	default:
		a.lineIssue(line, target, "relative ServerRoot")
		// httpd passes a NULL base to apr_filepath_merge. Its working
		// directory at config read time is unknown to the audit.
		a.serverRoot = ""
	}
	a.rootDepth = len(a.containers)
	if a.rootDepth != 0 {
		a.lineIssue(line, target, "ServerRoot in a section")
	}
	if a.lostScope {
		a.forgetRoot()
	}
}

func apacheArgumentHasVariable(arg string) bool {
	return strings.Contains(arg, "${")
}

// expandApacheInclude resolves an Include target. A glob reports an error
// when a directory it walked could not be read: filepath.Glob drops those
// errors, so an unreadable directory would look empty.
func expandApacheInclude(in webConfigInput, target string) (paths []string, globbed bool, err error) {
	if !apacheIncludeHasGlob(target) {
		return []string{target}, false, nil
	}
	matches, err := in.Glob(target, apacheIncludeGlob)
	sort.Strings(matches)
	return matches, true, err
}

// apacheIncludeTarget anchors a relative Include argument at serverRoot.
func apacheIncludeTarget(target, serverRoot string) string {
	if !filepath.IsAbs(target) {
		target = filepath.Join(serverRoot, target)
	}
	// APR normalizes absolute as well as relative Include arguments.
	return filepath.Clean(target)
}

func apacheContinuationPrefix(line string) (string, bool) {
	// Only a backslash immediately before LF or CRLF continues a line.
	// Spaces after a comment's backslash must not swallow the next setting.
	if !strings.HasSuffix(line, "\n") {
		return line, false
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	if !strings.HasSuffix(line, "\\") {
		return line, false
	}
	return line[:len(line)-1], true
}

func stripApacheComment(line string) string {
	// httpd only treats a leading hash as a comment. A hash in an Include
	// path is literal; truncating it can silently select a different tree.
	if strings.HasPrefix(strings.TrimLeft(line, " \t\r\n\v\f"), "#") {
		return ""
	}
	return line
}

// parseApacheDirectiveFields handles the quoting and escapes accepted in
// include paths and container arguments.
func parseApacheDirectiveFields(line string) ([]string, bool) {
	var fields []string
	for {
		line = strings.TrimLeft(line, " \t\r\n\v\f")
		if line == "" {
			return fields, true
		}
		var field strings.Builder
		var quote byte
		if line[0] == '\'' || line[0] == '"' {
			quote, line = line[0], line[1:]
		}
		i := 0
		for i < len(line) {
			c := line[i]
			if quote != 0 && c == quote || quote == 0 && strings.ContainsRune(" \t\r\n\v\f", rune(c)) {
				break
			}
			if c == '\r' || c == '\n' {
				return fields, false
			}
			// ap_getword_conf only decodes a doubled backslash or the
			// matching quote inside a quoted argument.
			if c == '\\' && i+1 < len(line) && (line[i+1] == '\\' || quote != 0 && line[i+1] == quote) {
				i++
				c = line[i]
			}
			field.WriteByte(c)
			i++
		}
		if quote != 0 {
			if i == len(line) {
				return fields, false
			}
			i++
		}
		fields = append(fields, field.String())
		line = line[i:]
	}
}

// apacheArguments splits a directive line or container argument. httpd takes
// an unterminated quoted argument up to the end of the text.
func apacheArguments(text string) []string {
	fields, complete := parseApacheDirectiveFields(text)
	if !complete {
		for _, quote := range []string{`"`, "'"} {
			if parts, ok := parseApacheDirectiveFields(text + quote); ok {
				return parts
			}
		}
	}
	return fields
}

type apacheParsedContainerTag struct {
	name    string
	label   string
	closing bool
}

func parseApacheContainerTag(line string) (apacheParsedContainerTag, bool, bool) {
	text := strings.TrimSpace(stripApacheComment(line))
	if !strings.HasPrefix(text, "<") {
		return apacheParsedContainerTag{}, false, true
	}
	wordEnd := strings.IndexAny(text, " \t\r\n\v\f")
	if strings.HasPrefix(text, "</") {
		word := text
		if wordEnd >= 0 {
			word = text[:wordEnd]
		}
		// Closing tags are directive names, not section arguments. httpd
		// checks the whole first word, including its terminating bracket.
		if !strings.HasSuffix(word, ">") {
			return apacheParsedContainerTag{}, true, false
		}
		name := word[2 : len(word)-1]
		if name == "" || strings.ContainsAny(name, "<>") {
			return apacheParsedContainerTag{}, true, false
		}
		if wordEnd >= 0 {
			switch strings.ToLower(name) {
			case "ifmodule", "ifdefine", "ifversion", "iffile", "ifsection", "ifdirective":
				// Active read-time sections require an exact closing line.
				// Their runtime condition is unavailable to this parser.
				return apacheParsedContainerTag{}, true, false
			}
		}
		return apacheParsedContainerTag{name: name, label: name, closing: true}, true, true
	}
	// Core section handlers end their arguments at the last '>'. A bracket
	// inside the directive name cannot terminate a nonempty argument list.
	end := strings.LastIndexByte(text, '>')
	if end < 0 || (wordEnd >= 0 && end < wordEnd) || (wordEnd < 0 && end != len(text)-1) {
		return apacheParsedContainerTag{}, true, false
	}
	label := strings.TrimSpace(text[1:end])
	fields, valid := parseApacheDirectiveFields(label)
	if !valid || len(fields) == 0 {
		return apacheParsedContainerTag{}, true, false
	}
	// mod_version parses a fixed argument list instead of raw section text.
	if strings.EqualFold(fields[0], "IfVersion") && end != len(text)-1 {
		return apacheParsedContainerTag{}, true, false
	}
	return apacheParsedContainerTag{name: fields[0], label: label}, true, true
}

type apacheLineContext struct {
	Scope         []string
	ScopeKey      []string
	Condition     string
	LateCondition bool
	// VHostID is 0 in the main server and numbers each VirtualHost
	// occurrence from 1 in expansion order.
	VHostID int
}

// apacheVHostScope is the opening line of one VirtualHost occurrence.
// Condition is the apacheLineContext.Condition of its opening line.
type apacheVHostScope struct {
	ID        int
	File      string
	Line      int
	Condition string
}

// apacheVHostScopes returns every VirtualHost occurrence, empty ones
// included, with the IDs walkApacheLines assigns.
func apacheVHostScopes(lines []apacheConfigLine) []apacheVHostScope {
	var out []apacheVHostScope
	walkApacheLinesScoped(lines, func(apacheConfigLine, []string, apacheLineContext) {}, func(id int, line apacheConfigLine, ctx apacheLineContext) {
		out = append(out, apacheVHostScope{ID: id, File: line.File, Line: line.Line, Condition: ctx.Condition})
	})
	return out
}

// walkApacheLines calls fn for directive lines and validates the container
// stack. A mismatched close never pops an unrelated scope.
func walkApacheLines(lines []apacheConfigLine, fn func(apacheConfigLine, []string, apacheLineContext)) bool {
	return walkApacheLinesScoped(lines, fn, nil)
}

func walkApacheLinesScoped(lines []apacheConfigLine, fn func(apacheConfigLine, []string, apacheLineContext), vhost func(int, apacheConfigLine, apacheLineContext)) bool {
	type container struct {
		file            string
		name            string
		label           string
		key             string
		scoped          bool
		conditional     bool
		lateConditional bool
		vhostID         int
	}

	var stack []container
	valid := true
	serial := 0
	vhosts := 0

	context := func() apacheLineContext {
		var ctx apacheLineContext
		var conditions []string
		for _, item := range stack {
			if item.scoped {
				ctx.Scope = append(ctx.Scope, item.label)
				ctx.ScopeKey = append(ctx.ScopeKey, item.key)
			}
			if item.conditional {
				conditions = append(conditions, item.key)
			}
			if item.lateConditional {
				ctx.LateCondition = true
			}
			if item.vhostID != 0 {
				ctx.VHostID = item.vhostID
			}
		}
		ctx.Condition = strings.Join(conditions, "\x1e")
		return ctx
	}

	for i, line := range lines {
		if i > 0 && lines[i-1].unwind != 0 {
			valid = false
			stack = stack[:len(stack)-lines[i-1].unwind]
		}
		text := strings.TrimSpace(stripApacheComment(line.Text))
		if text == "" {
			continue
		}
		tag, isContainer, tagValid := parseApacheContainerTag(text)
		if isContainer {
			if !tagValid || apacheArgumentHasVariable(tag.name) {
				valid = false
				continue
			}
			if tag.closing {
				if len(stack) == 0 || stack[len(stack)-1].file != line.File || !strings.EqualFold(stack[len(stack)-1].name, tag.name) {
					valid = false
					continue
				}
				stack = stack[:len(stack)-1]
				continue
			}

			serial++
			lowerName := strings.ToLower(tag.name)
			conditional := apacheConditionalContainers[lowerName]
			key := canonicalApacheContainerKey(tag.label)
			if conditional || lowerName == "virtualhost" {
				key += "\x00" + strconv.Itoa(serial)
			}
			vhostID := 0
			if lowerName == "virtualhost" {
				vhosts++
				vhostID = vhosts
				if vhost != nil {
					vhost(vhostID, line, context())
				}
			}
			stack = append(stack, container{
				file:            line.File,
				name:            tag.name,
				label:           normalizeApacheContainerLabel(tag.label),
				key:             key,
				scoped:          !conditional,
				conditional:     conditional,
				lateConditional: lowerName == "if" || lowerName == "else" || lowerName == "elseif",
				vhostID:         vhostID,
			})
			continue
		}

		fields, fieldsValid := parseApacheDirectiveFields(text)
		if !fieldsValid {
			valid = false
			continue
		}
		if len(fields) > 0 {
			fn(line, fields, context())
		}
	}
	return valid && len(stack) == 0
}

func canonicalApacheContainerKey(label string) string {
	fields, valid := parseApacheDirectiveFields(label)
	if !valid || len(fields) == 0 {
		return strings.ToLower(strings.TrimSpace(label))
	}
	fields[0] = strings.ToLower(fields[0])
	return strings.Join(fields, "\x1f")
}

func normalizeApacheContainerLabel(label string) string {
	fields, valid := parseApacheDirectiveFields(label)
	if !valid {
		return strings.TrimSpace(label)
	}
	return strings.Join(fields, " ")
}

type apacheDirectiveValue struct {
	File            string
	Scope           string
	Value           string
	Conditional     bool
	lateConditional bool
	scopeKey        string
}

// apacheDirectiveValues returns the last explicit value in each scope and
// keeps conditional branches separate from the unconditional default.
func apacheDirectiveValues(lines []apacheConfigLine, directive string) ([]apacheDirectiveValue, bool) {
	const serverScope = "server config"
	values := make(map[string]apacheDirectiveValue)
	var order []string
	conditionalValues := make(map[string]apacheDirectiveValue)
	var conditionalOrder []string
	directiveValid := true

	containersValid := walkApacheLines(lines, func(line apacheConfigLine, fields []string, ctx apacheLineContext) {
		if !strings.EqualFold(fields[0], directive) {
			return
		}
		if len(fields) < 2 {
			directiveValid = false
			return
		}

		key := serverScope
		displayScope := serverScope
		if len(ctx.Scope) > 0 {
			key = strings.Join(ctx.ScopeKey, "\x1d")
			displayScope = strings.Join(ctx.Scope, " > ")
		}
		value := apacheDirectiveValue{
			File:            line.File,
			Scope:           displayScope,
			Value:           strings.Join(fields[1:], " "),
			Conditional:     ctx.Condition != "",
			lateConditional: ctx.LateCondition,
			scopeKey:        key,
		}
		if value.Conditional {
			conditionalKey := key + "\x00" + ctx.Condition
			if _, seen := conditionalValues[conditionalKey]; !seen {
				conditionalOrder = append(conditionalOrder, conditionalKey)
			}
			conditionalValues[conditionalKey] = value
			return
		}

		if _, seen := values[key]; !seen {
			order = append(order, key)
		}
		values[key] = value
		for conditionalKey, conditionalValue := range conditionalValues {
			if conditionalValue.scopeKey == key && !conditionalValue.lateConditional {
				conditionalValue.File = value.File
				conditionalValue.Value = value.Value
				conditionalValues[conditionalKey] = conditionalValue
			}
		}
	})

	out := make([]apacheDirectiveValue, 0, len(values)+len(conditionalValues))
	for _, key := range order {
		out = append(out, values[key])
	}
	for _, key := range conditionalOrder {
		out = append(out, conditionalValues[key])
	}
	return out, containersValid && directiveValid
}

func apacheIndexesScopes(lines []apacheConfigLine) []string {
	scopes, _ := apacheIndexesScopesWithStatus(lines)
	return scopes
}

func apacheIndexesScopesWithStatus(lines []apacheConfigLine) ([]string, bool) {
	const serverScope = "server config"
	effective := make(map[string]bool)
	conditionalEffective := make(map[string]bool)
	conditionalScopes := make(map[string]string)
	lateConditional := make(map[string]bool)
	displayScopes := make(map[string]string)
	seen := make(map[string]bool)
	var order []string
	optionsValid := true

	containersValid := walkApacheLines(lines, func(_ apacheConfigLine, fields []string, ctx apacheLineContext) {
		if !strings.EqualFold(fields[0], "Options") {
			return
		}
		if len(fields) < 2 {
			optionsValid = false
			return
		}

		key := serverScope
		displayScope := serverScope
		if len(ctx.Scope) > 0 {
			key = strings.Join(ctx.ScopeKey, "\x1d")
			displayScope = strings.Join(ctx.Scope, " > ")
		}
		if !seen[key] {
			seen[key] = true
			order = append(order, key)
			displayScopes[key] = displayScope
		}

		if ctx.Condition != "" {
			conditionalKey := key + "\x00" + ctx.Condition
			current, exists := conditionalEffective[conditionalKey]
			if !exists {
				current = effective[key]
			}
			conditionalEffective[conditionalKey] = optionsEnableIndexes(fields[1:], current)
			conditionalScopes[conditionalKey] = key
			lateConditional[conditionalKey] = ctx.LateCondition
			return
		}

		effective[key] = optionsEnableIndexes(fields[1:], effective[key])
		for conditionalKey, conditionalValue := range conditionalEffective {
			if conditionalScopes[conditionalKey] == key && !lateConditional[conditionalKey] {
				conditionalEffective[conditionalKey] = optionsEnableIndexes(fields[1:], conditionalValue)
			}
		}
	})

	var out []string
	for _, key := range order {
		enabled := effective[key]
		for conditionalKey, conditionalValue := range conditionalEffective {
			if conditionalScopes[conditionalKey] == key && conditionalValue {
				enabled = true
				break
			}
		}
		if enabled {
			out = append(out, displayScopes[key])
		}
	}
	return out, containersValid && optionsValid
}

// optionsEnableIndexes applies one Options directive to the scope's current
// state. Signed tokens merge; bare tokens replace the option set.
func optionsEnableIndexes(tokens []string, current bool) bool {
	merge := false
	for _, token := range tokens {
		if strings.HasPrefix(token, "+") || strings.HasPrefix(token, "-") {
			merge = true
			break
		}
	}
	if !merge {
		for _, token := range tokens {
			if strings.EqualFold(token, "Indexes") || strings.EqualFold(token, "All") {
				return true
			}
		}
		return false
	}
	for _, token := range tokens {
		name := strings.TrimLeft(token, "+-")
		if !strings.EqualFold(name, "Indexes") && !strings.EqualFold(name, "All") {
			continue
		}
		current = strings.HasPrefix(token, "+")
	}
	return current
}
