package checks

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/contenttype"
	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/yara"
)

// YARAEvidence judges one scanned window once, for every rule that matched it.
type YARAEvidence struct {
	backend yara.Backend
	judged  bool
	proven  bool
	live    []yara.Match // matches on the code alone
}

// NewYARAEvidence returns the evidence for one window that backend scanned.
func NewYARAEvidence(backend yara.Backend) *YARAEvidence {
	return &YARAEvidence{backend: backend}
}

func (e *YARAEvidence) supports(path string, window []byte, size int64, rule string) bool {
	if !e.judged {
		e.judged = true
		var code []byte
		e.proven, code = yaraExecutableEvidence(path, window, size)
		if code != nil && e.backend != nil {
			// A failed scan confirms nothing.
			if matches, err := yara.ScanBytesChecked(e.backend, path, code); err == nil {
				e.live = matches
			}
		}
	}
	return e.proven || slices.ContainsFunc(e.live, func(m yara.Match) bool {
		return m.RuleName == rule && yaraRuleMayAct(m)
	})
}

// BindYARAResponse ties the response to the file descriptor and window the
// engine judged. A batch must never promote an inert head with a busy tail,
// or recover a missing identity by opening a later file at the same name.
// evidence belongs to this window and rule is the one the finding reports.
func BindYARAResponse(f *alert.Finding, info os.FileInfo, window []byte, rule string, evidence *YARAEvidence) {
	if !f.RuleMayQuarantine {
		return
	}
	if info == nil || !info.Mode().IsRegular() || !CanFingerprintContent(info.Size()) || f.ContentSHA256 == "" || len(window) < 512 || int64(len(window)) > info.Size() {
		f.RuleMayQuarantine = false
		return
	}
	if !evidence.supports(f.FilePath, window, info.Size(), rule) {
		f.RuleMayQuarantine = false
		return
	}
	f.YARAWindowSize, f.YARAWindowSHA256 = len(window), hashBytes(window)
	if int64(len(window)) == info.Size() && f.YARAWindowSHA256 != f.ContentSHA256 {
		f.RuleMayQuarantine = false
		return
	}
	f.ScanFileIdentity = contentIdentity(info, f.ContentSHA256)
	f.RuleMayQuarantine = f.ScanFileIdentity != ""
}

// A digest completed from a partial read must still cover the matched prefix.
func yaraScannedContent(f alert.Finding, whole []byte, identity string) bool {
	n := f.YARAWindowSize
	if identity == "" || identity != f.ScanFileIdentity || n <= 0 || n > len(whole) {
		return false
	}
	if n == len(whole) {
		return f.YARAWindowSHA256 == f.ContentSHA256
	}
	return hashBytes(whole[:n]) == f.YARAWindowSHA256
}

// The account can add a name to the file or touch it at any time, so neither
// may stop the response. The file and its content are what the engine judged.
func yaraSameTarget(f alert.Finding, info os.FileInfo) bool {
	return f.RuleMayQuarantine && !f.ScanCarryForward && f.ScanFileIdentity != "" &&
		info.Mode().IsRegular() && CanFingerprintContent(info.Size()) &&
		f.ScanFileIdentity == contentIdentity(info, f.ContentSHA256) &&
		(f.Site == nil || siteStillBound(f.Site))
}

// A budget reservation or package lookup may outlive the original stat.
func yaraCurrentTarget(f alert.Finding, expected os.FileInfo) bool {
	info, err := osFS.Lstat(f.FilePath)
	return err == nil && sameFileAndSize(expected, info) && yaraSameTarget(f, info)
}

const (
	yaraRequestName = `\$_(?-i:POST|GET|COOKIE|REQUEST)`
	yaraRequestKey  = yaraRequestName + `\s*\[\s*(?:'[^'\\\]]*'|"[^"\\\]$]*"|\w+)\s*\]`
	yaraUnwrap      = `(?:base64_decode|gzinflate|str_rot13|urldecode|trim|stripslashes)\s*\(\s*@?\s*`
	// yaraFirstArgument reads up to the first argument of a call.
	yaraFirstArgument = `\s*\(\s*@?\s*(` + yaraUnwrap + `)?`
	yaraRunNames      = `system|exec|passthru|shell_exec|popen|proc_open|eval`
)

var (
	yaraCookieValue  = regexp.MustCompile(`s:5:"Value";s:\d+:"(<\?php\s+[^"\x00]+)";`)
	yaraCookieFile   = regexp.MustCompile(`filename";s:\d+:"[^"\x00]+\.php";`)
	yaraHalt         = regexp.MustCompile(`(?i)\b__halt_compiler\s*\(`)
	yaraRequestSink  = regexp.MustCompile(`(?i)\b(?:` + yaraRunNames + `)` + yaraFirstArgument + yaraRequestName + `\s*\[`)
	yaraPackedSink   = regexp.MustCompile(`(?i)\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|gzdecode|openssl_decrypt|curl_exec|file_get_contents)\s*\(`)
	yaraRunnerProbe  = regexp.MustCompile(`(?i)\bfunction_exists\s*\(\s*['"](shell_exec|exec|passthru|system|proc_open|popen)['"]\s*\)`)
	yaraRunnerReport = regexp.MustCompile(`(?i)\becho\s+[^;]{0,128}\b(?:implode|join)\s*\([^;]{1,128}\)\s*:\s*ini_get\s*\(\s*['"]disable_functions['"]\s*\)`)

	yaraNamedCall    = regexp.MustCompile(`(?i)\b(?:` + yaraRunNames + `|pcntl_exec|assert|create_function)\s*\(`)
	yaraVariableSink = regexp.MustCompile(`(?i)\b(` + yaraRunNames + `)` + yaraFirstArgument + `\$`)
	yaraVariableArg  = regexp.MustCompile(`(?i)^` + yaraFirstArgument + `\$`)
	// Group 1, 2 or 3 is the key of a request value, group 4 a variable name.
	yaraValue = regexp.MustCompile(`^\$(?:_(?:POST|GET|COOKIE|REQUEST)\s*\[\s*(?:'([^'\\\]]*)'|"([^"\\\]$]*)"|(\w+))\s*\]|(` + phpName + `))`)
	// Group 1 or 2 supplies a request value or a reference to its callable.
	// Group 3 must resolve to a decoder at the call site.
	yaraAssigned = regexp.MustCompile(`(?i)^\s*=\s*@?\s*(?:(` + yaraRequestKey + `|(?:` + yaraRequestKey + `|\$` + phpName + `)\s*\(\s*\.\.\.\s*\))\s*;|` +
		yaraUnwrap + `(` + yaraRequestKey + `)\s*\)\s*;|` +
		`(?:base64_decode|gzinflate|gzuncompress|str_rot13|gzdecode|openssl_decrypt|(\$` + phpName + `))\s*\()`)
	yaraExistence = regexp.MustCompile(`(?i)\b(?:isset|empty|if|elseif|while)\s*\([^()]*\)`)
	yaraLookalike = regexp.MustCompile(`(?i)\$_(?:POST|GET|COOKIE|REQUEST)\b`)
	// yaraOwnPath is a path below the file itself, whatever functions build it.
	yaraOwnPath = regexp.MustCompile(`(?i)(?:\w+\s*\(\s*)+__(?:FILE|DIR)__\s*(?:(?:,\s*\d+\s*)?\)\s*)+`)
	yaraAnyCall = regexp.MustCompile(`\w\s*\(`)
	yaraStream  = regexp.MustCompile(`(?i)["'](?:data:|[a-z][\w.+-]*://)`)
)

// A category covers dual-use tools, documentation and signatures embedded
// as data. Entropy is common in all three. Require independent evidence in
// executable code before allowing a match to change a file.
//
// proven is that evidence. Otherwise code, when set, is what PHP runs of the
// file with strings and comments blanked: it can run other code, but only a
// rule that still matches it shows that the match was not data.
func yaraExecutableEvidence(path string, data []byte, size int64) (proven bool, code []byte) {
	source := string(data)
	packed := packedRealtimeContent(source)
	candidate := hiddenAdminCandidate(source)
	if !packed && !candidate {
		return false, nil
	}
	// A PHAR can run its deserialization gadget without a PHP handler for
	// its extension. An image containing example PHP alone is not a gadget.
	if metadata := phar.Metadata(data); metadata != nil && int64(len(data)) == size {
		return packed && yaraArchiveShell(metadata), nil
	}
	if !contenttype.IsExecutablePHPExt(filepath.Ext(path)) || PHPTerminatesImmediately(data) {
		return false, nil
	}
	executable, structure := yaraExecutableCode(source)
	if candidate && yaraPlainPHP(source) && hiddenAdminInCode(executable, structure) {
		return true, nil
	}
	if !packed {
		return false, nil
	}
	if yaraDirectEvidence(executable, structure) {
		return true, nil
	}
	// PHP also runs the expressions inside its strings.
	structure = exposePHPInterpolations(structure, executable)
	calls := scanPHPIndirectCalls(executable)
	if calls.resolvedHidden || yaraRequestRuns(executable, structure, calls) {
		return true, nil
	}
	// A backtick is a command, not a string.
	live := exposePHPInterpolations(stripPHPStringsKeeping(executable, func(token string) bool { return token[0] == '`' }), executable)
	if len(calls.named) == 0 && !yaraSinkInCode(structure, yaraNamedCall) && !strings.Contains(live, "`") && !hasPHPVariableInclude(executable, structure) {
		return false, nil
	}
	if len(phpRequestReads(executable, live)) == 0 {
		return false, nil
	}
	return false, yaraLiveCode(source, live)
}

func yaraArchiveShell(metadata []byte) bool {
	jar, ok := bytes.CutPrefix(metadata, []byte(`O:31:"GuzzleHttp\Cookie\FileCookieJar":`))
	if !ok || !yaraCookieFile.Match(jar) {
		return false
	}
	_, cookie, ok := bytes.Cut(jar, []byte(`O:27:"GuzzleHttp\Cookie\SetCookie":`))
	if !ok {
		return false
	}
	value := yaraCookieValue.FindSubmatch(cookie)
	return value != nil && yaraSinkInCode(stripPHPStringsFromCode(PHPExecutableCode(string(value[1]))), yaraRequestSink)
}

// yaraPlainPHP reports a text file that opens with the full PHP tag.
func yaraPlainPHP(source string) bool {
	start := strings.TrimSpace(source)
	return len(start) > 5 && strings.EqualFold(start[:5], "<?php") && isPHPOpenTagSpace(start[5]) && strings.IndexByte(source, 0) < 0
}

// yaraDirectEvidence reports a loader or a probe for command runners.
// All argument checks need the same scope information as indirect calls.
func yaraDirectEvidence(code, structure string) bool {
	for offset := 0; offset < len(code); {
		line, _, _ := strings.Cut(code[offset:], "\n")
		if cleanRegexpMaliciousInclude.MatchString(line) && structure[offset+strings.IndexByte(line, '@')] == '@' {
			return true
		}
		offset += len(line) + 1
	}
	// A diagnostics library may test for many backends. Require the probe
	// to print the list of runners or the disabled functions as a fallback.
	if !yaraRunnerReport.MatchString(code) {
		return false
	}
	probe := stripPHPStringsKeeping(code, func(token string) bool {
		if len(token) < 2 {
			return false
		}
		name := strings.ToLower(token[1 : len(token)-1])
		_, runner := phpShellCallNames[name]
		return runner || name == "disable_functions"
	})
	if !yaraRunnerReport.MatchString(probe) {
		return false
	}
	runners := map[string]bool{}
	for offset := 0; offset < len(probe); {
		at := yaraRunnerProbe.FindStringSubmatchIndex(probe[offset:])
		if at == nil {
			break
		}
		start := offset + at[0]
		if yaraFunctionCall(structure, start) {
			runners[strings.ToLower(code[offset+at[2]:offset+at[3]])] = true
			if len(runners) >= 4 {
				return true
			}
		}
		offset += at[1]
	}
	return false
}

// yaraExecutableCode returns the code PHP runs, and the same code with its
// strings blanked. Offsets are the same in both.
func yaraExecutableCode(source string) (code, structure string) {
	// A short tag can be literal page output on the same host.
	views := phpShortTagViews(source)
	code = PHPExecutableCode(views[len(views)-1])
	structure = stripPHPStringsFromCode(code)
	end := phpCompiledEnd(structure)
	return code[:end], structure[:end]
}

// PHP stops compiling at __halt_compiler. Data after it may contain
// arbitrary examples, including intact PHP opening tags.
func phpCompiledEnd(structure string) int {
	for offset := 0; offset < len(structure); {
		halt := yaraHalt.FindStringIndex(structure[offset:])
		if halt == nil {
			break
		}
		at := offset + halt[0]
		// "\__halt_compiler" is a function PHP does not have. Code before it runs.
		if yaraFunctionCall(structure, at) && (at == 0 || structure[at-1] != '\\') {
			return at
		}
		offset += halt[1]
	}
	return len(structure)
}

func yaraSinkInCode(structure string, sink *regexp.Regexp) bool {
	for offset := 0; offset < len(structure); {
		at := sink.FindStringIndex(structure[offset:])
		if at == nil {
			break
		}
		if yaraFunctionCall(structure, offset+at[0]) {
			return true
		}
		offset += at[1]
	}
	return false
}

// A regexp word boundary also matches inside a non-ASCII PHP identifier.
func yaraFunctionCall(structure string, start int) bool {
	if start > 0 && (isPHPNameByte(structure[start-1]) ||
		structure[start-1] == '\\' && start > 1 && isPHPNameByte(structure[start-2])) {
		return false
	}
	return StartsPHPFunctionCall(structure, start)
}

// A decoder used as a condition, comparison or lookup does not supply
// the code. Match its own closing parenthesis before judging the result.
func yaraRunsResult(code, structure string, open int, wrapped bool) bool {
	close := phpRequestIndexEnd(structure, open)
	return close >= 0 && structure[close] == ')' && yaraRunArgumentEnds(code, structure, close+1, wrapped)
}

func yaraRunArgumentEnds(code, structure string, end int, wrapped bool) bool {
	next := skipPHPWhitespace(code, end)
	if wrapped {
		if next >= len(code) || code[next] != ')' {
			return false
		}
		next = skipPHPWhitespace(code, next+1)
	}
	if next >= len(code) || code[next] != '.' {
		return next < len(code) && (code[next] == ')' || code[next] == ',')
	}
	// A concatenation may itself be tested to choose a fixed command.
	// Ignore punctuation in literal text and nested argument lists.
	for n := 0; next < len(structure) && n < maxPHPRequestTokens; n++ {
		switch structure[next] {
		case ')', ',':
			return true
		case '?', ':', '=', '!', '<', '>', '|', '&', ';':
			return false
		case '(', '[', '{':
			if next = phpRequestIndexEnd(structure, next); next < 0 {
				return false
			}
		}
		next = skipPHPWhitespace(structure, next+1)
	}
	return false
}

type yaraSinkArgument struct{ eval, wrapped bool }

// Index the first argument of each execution function, including calls
// whose name is known only after following variable assignments.
func yaraRunArguments(structure string, calls *phpIndirectScan, redirects bool) map[int]yaraSinkArgument {
	sinks := make(map[int]yaraSinkArgument)
	for _, m := range yaraVariableSink.FindAllStringSubmatchIndex(structure, -1) {
		eval := strings.EqualFold(structure[m[2]:m[3]], "eval")
		wrapped := m[4] >= 0
		global := eval || m[0] > 0 && structure[m[0]-1] == '\\'
		if yaraFunctionCall(structure, m[0]) && (!redirects || global && !wrapped) {
			sinks[m[1]-1] = yaraSinkArgument{eval, wrapped}
		}
	}
	for _, call := range calls.named {
		m := yaraVariableArg.FindStringSubmatchIndex(structure[call.open:])
		// The first argument to create_function names its parameters.
		if m == nil || call.name == "create_function" || redirects && m[2] >= 0 {
			continue
		}
		if call.name == "assert" {
			// A plain or trimmed assertion can simply test a request flag.
			if m[2] < 0 {
				continue
			}
			name, _, _ := strings.Cut(structure[call.open+m[2]:call.open+m[3]], "(")
			if strings.EqualFold(strings.TrimSpace(name), "trim") {
				continue
			}
		}
		sinks[call.open+m[1]-1] = yaraSinkArgument{call.name == "eval", m[2] >= 0}
	}
	return sinks
}

// yaraRequestValue is a request value, or a variable the script puts one in.
type yaraRequestValue struct {
	source   *yaraRequestValue // the request value the variable holds
	array    string            // the superglobal this key came from
	field    *yaraRequestField // same key, possibly supplied by a different superglobal
	decoded  bool              // the variable holds decoded text
	callable bool              // the variable holds a first-class callable
	run      bool              // called, or run by eval or a shell
	eval     bool              // run by eval
	other    bool              // used for anything else
}

type yaraRequestScope struct {
	values map[string]*yaraRequestValue
	arrow  bool
}

// Arrow bodies read the enclosing variable unless a parameter or local
// binding shadows it. A closure captures only the variables in its use list.
func yaraCapturedValue(scopes []yaraRequestScope, key string) *yaraRequestValue {
	for n, depth := len(scopes)-2, 0; n >= 0 && depth < maxPHPNameParens; n, depth = n-1, depth+1 {
		if v := scopes[n].values[key]; v != nil {
			return &yaraRequestValue{source: v.source, decoded: v.decoded, callable: v.callable, other: v.other}
		}
		if !scopes[n].arrow {
			break
		}
	}
	return nil
}

// Keep GET, POST and cookies distinct. A check through REQUEST can
// cover any of them, but checking one source cannot validate another.
type yaraRequestField struct {
	sources []*yaraRequestValue // at most one per array
}

func (f *yaraRequestField) shareChecks() {
	var request *yaraRequestValue
	checked := false
	for _, v := range f.sources {
		if v.array == "_REQUEST" {
			request = v
		}
		checked = checked || v.other
	}
	if request == nil {
		return
	}
	if request.other {
		for _, v := range f.sources {
			v.other = true
		}
	}
	request.other = checked
}

type yaraRequestBindings struct {
	code, structure string
	redirects       bool
	decoders        map[int]bool
	scopes          []yaraRequestScope
	fields          map[string]*yaraRequestField
	values          []*yaraRequestValue
	boundaries      []phpScopeEvent
}

// The indirect scan and this walk visit the same source in offset order.
func (b *yaraRequestBindings) advance(at int) byte {
	var bind byte
	for len(b.boundaries) > 0 && b.boundaries[0].at <= at {
		switch b.boundaries[0].kind {
		case '(':
			b.scopes = append(b.scopes, yaraRequestScope{})
		case ')':
			b.scopes = b.scopes[:len(b.scopes)-1]
		case '>':
			b.scopes[len(b.scopes)-1].arrow = true
		case '$', 'g':
			if b.boundaries[0].at == at {
				bind = b.boundaries[0].kind
			}
		}
		b.boundaries = b.boundaries[1:]
	}
	return bind
}

func (b *yaraRequestBindings) value(key string, at int, bind byte) *yaraRequestValue {
	if key[0] == '[' {
		base, _, _ := readPHPVariableName(b.code, at)
		field := b.fields[key]
		if field == nil {
			field = &yaraRequestField{}
			b.fields[key] = field
		}
		for _, v := range field.sources {
			if v.array == base {
				return v
			}
		}
		v := &yaraRequestValue{array: base, field: field}
		field.sources = append(field.sources, v)
		b.values = append(b.values, v)
		return v
	}
	scope := &b.scopes[len(b.scopes)-1]
	if scope.values == nil {
		scope.values = make(map[string]*yaraRequestValue)
	}
	if bind == 'g' {
		globals := b.scopes[0].values
		if globals[key] == nil {
			globals[key] = &yaraRequestValue{}
			b.values = append(b.values, globals[key])
		}
		scope.values[key] = globals[key]
	}
	v := scope.values[key]
	if v == nil {
		if bind == '$' || scope.arrow {
			v = yaraCapturedValue(b.scopes, key)
		}
		if v == nil {
			v = &yaraRequestValue{}
		}
		scope.values[key] = v
		b.values = append(b.values, v)
	}
	return v
}

// Return the source offset already accounted for here. Visiting it again
// as an unrelated read would count the assignment itself as a check.
func (b *yaraRequestBindings) assign(v *yaraRequestValue, key string, end int) int {
	code, structure := b.code, b.structure
	if isPHPRequestArray(key) {
		return -1
	}
	m := yaraAssigned.FindStringSubmatchIndex(code[end:])
	if m == nil || b.redirects && m[2] < 0 && m[6] < 0 {
		v.other = true
		return -1
	}
	from := max(m[2], m[4])
	if from < 0 {
		open := end + m[1] - 1
		if m[6] >= 0 && !b.decoders[open] {
			v.other = true
			return -1
		}
		close := phpRequestIndexEnd(structure, open)
		if close < 0 || structure[close] != ')' || !strings.HasPrefix(strings.TrimLeft(code[close+1:], " \t\r\n"), ";") {
			v.other = true
			return -1
		}
		v.other = v.other || v.source != nil
		v.decoded = true
		return -1
	}
	assigned := end + from
	name, _ := yaraValueAt(code, assigned)
	source := b.value(name, assigned, 0)
	if name[0] != '[' {
		source = source.source
		if source == nil {
			v.other = true
			return assigned
		}
	}
	if v.other && v.source != nil {
		v.source.other = true
	}
	v.other = v.other || v.decoded || v.source != nil && v.source.field != source.field
	v.source = source
	v.callable = m[2] >= 0 && code[end+m[3]-1] == ')'
	return assigned
}

func (b *yaraRequestBindings) proven(calls *phpIndirectScan) bool {
	// A check on one copy limits the same key read again or through
	// $_REQUEST. Propagate it before judging any call, in either order.
	request := false
	for _, v := range b.values {
		if v.other && v.source != nil {
			v.source.other = true
		}
		if v.run && !v.other {
			if v.decoded && v.eval {
				return true
			}
			request = true
		}
	}
	if !request {
		return false
	}
	// Consult the request scan once, only for request-based evidence.
	// It also follows copies of the whole array and computed writes.
	scan := scanPHPRequest(b.code, b.structure, calls)
	if scan.uncertainRequest() {
		return false
	}
	for index, field := range b.fields {
		// Share each scan's checks only once. Going through REQUEST
		// twice would let a check on POST cover GET.
		field.shareChecks()
		index = phpRequestIndex("", index[1:])
		for _, v := range field.sources {
			if in := scan.inputs[v.array+index]; in != nil && (in.checked || in.uncertain) {
				v.other = true
			}
		}
	}
	return slices.ContainsFunc(b.values, func(v *yaraRequestValue) bool {
		return v.run && !v.other && (v.array != "" || v.source != nil && !v.source.other)
	})
}

// yaraRequestRuns reports whether a request names the function PHP calls, or
// whether its value, or decoded text, reaches eval or a shell through a
// variable. The script must use the value for nothing else: any other use can
// be the check that makes the call harmless.
func yaraRequestRuns(code, structure string, calls *phpIndirectScan) bool {
	redirects := calls.mayRedirect()
	if !redirects {
		for _, m := range yaraPackedSink.FindAllStringIndex(structure, -1) {
			if yaraFunctionCall(structure, m[0]) && yaraRunsResult(code, structure, m[1]-1, false) {
				return true
			}
		}
	}
	sinks := yaraRunArguments(structure, calls, redirects)
	tests := yaraExistence.FindAllStringIndex(structure, -1)
	b := yaraRequestBindings{
		code: code, structure: structure, redirects: redirects, decoders: calls.decoders,
		scopes:     []yaraRequestScope{{values: make(map[string]*yaraRequestValue)}},
		fields:     make(map[string]*yaraRequestField),
		boundaries: calls.boundaries,
	}
	assigned, runsDecoder := -1, false
	walkPHPInterpolations(code, nil, nil, func(at int, _ byte, _ bool) {
		key, end := yaraValueAt(code, at)
		if end == 0 || at == assigned {
			return
		}
		bind := b.advance(at)
		v := b.value(key, at, bind)
		if bind != 0 {
			return
		}
		// Return early: a long blanked string would be searched once per variable.
		if structure[at] != '$' {
			v.other = true
			return
		}
		for len(tests) > 0 && tests[0][1] <= at {
			tests = tests[1:]
		}
		var next byte
		i := skipPHPWhitespace(code, end)
		ref := phpCallableReferenceEnd(code, i)
		if ref >= 0 {
			i = skipPHPWhitespace(code, ref)
		}
		if i < len(code) {
			next = code[i]
		}
		prev, _ := phpTokenBefore(structure, at)
		arg, sink := sinks[at]
		starts := StartsPHPFunctionCall(structure, at)
		// A handler invokes its callback argument. The same callable in
		// another argument can be data for the real callback.
		callback := (ref >= 0 || v.callable) && calls.callbacks[at]
		switch {
		case callback || starts && next == '(' && phpCallableReferenceEnd(code, i) < 0:
			if arg.eval && calls.decoders[i] && yaraRunsResult(code, structure, i, arg.wrapped) {
				runsDecoder = true
			} else if key[0] == '[' || v.source != nil {
				v.run = true
			}
		case sink && !v.callable && yaraRunArgumentEnds(code, structure, end, arg.wrapped):
			if key[0] == '[' || v.source != nil || v.decoded && arg.eval {
				v.run, v.eval = true, v.eval || arg.eval
			}
		case starts && next == '=' && key[0] != '[':
			assigned = b.assign(v, key, end)
		case len(tests) > 0 && tests[0][0] < at && prev >= 0 &&
			strings.IndexByte("(,!&|@", structure[prev]) >= 0 && strings.IndexByte("),&|", next) >= 0:
			// Asking whether the value is there does not limit it.
		default:
			v.other = true
		}
	})
	return runsDecoder || b.proven(calls)
}

// yaraValueAt returns a name for the variable at dollar and the offset behind
// it. A leading bracket distinguishes a request key from an ordinary variable.
func yaraValueAt(code string, dollar int) (string, int) {
	m := yaraValue.FindStringSubmatchIndex(code[dollar:])
	if m == nil {
		return "", 0
	}
	if m[8] >= 0 {
		return code[dollar+m[8] : dollar+m[9]], dollar + m[1]
	}
	for i := 2; i < 8; i += 2 {
		if m[i] >= 0 {
			return "[" + code[dollar+m[i]:dollar+m[i+1]], dollar + m[1]
		}
	}
	return "", 0
}

// hasPHPVariableInclude reports an include that is not a fixed local path.
func hasPHPVariableInclude(code, structure string) bool {
	for from := 0; ; {
		start, end, ok := nextIncludeExpression(structure, from)
		if !ok {
			return false
		}
		// A string that opens the path is blank in structure.
		target, variable := code[skipPHPWhitespaceBack(structure, 0, start):end], false
		walkPHPInterpolations(target, nil, nil, func(int, byte, bool) { variable = true })
		if variable || yaraStream.MatchString(target) || yaraAnyCall.MatchString(yaraOwnPath.ReplaceAllString(structure[start:end], "")) {
			return true
		}
		from = end
	}
}

// yaraLiveCode lays live out as a file for the rules: its size, its offsets
// and the opening tag of source stay. Rules ignore case, but $_get is a plain
// variable, so such a name must not pass for request input.
func yaraLiveCode(source, live string) []byte {
	out := bytes.Repeat([]byte(" "), len(source))
	copy(out, live)
	views := phpShortTagViews(source)
	view := views[len(views)-1]
	if open := strings.Index(view, "<?"); open >= 0 {
		tag := len("<?=")
		if view[open+2] != '=' {
			tag = len("<?php")
		}
		copy(out[open:], view[open:open+tag])
	}
	return yaraLookalike.ReplaceAllFunc(out, func(name []byte) []byte {
		if bytes.Equal(name, bytes.ToUpper(name)) {
			return name
		}
		return append([]byte("$_"), bytes.Repeat([]byte("x"), len(name)-2)...)
	})
}
