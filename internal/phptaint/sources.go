package phptaint

import (
	"slices"
	"strings"

	"github.com/VKCOM/php-parser/pkg/ast"

	"github.com/pidginhost/csm/internal/cms"
)

// buildLocalPathConstants collects every bootstrap path constant declared by
// the given CMS descriptors into a lookup set.
func buildLocalPathConstants(descriptors []cms.Descriptor) map[string]bool {
	out := make(map[string]bool)
	for _, d := range descriptors {
		for _, c := range d.PathConstants {
			out[c] = true
		}
	}
	return out
}

// alwaysRemote functions can only acquire content over the network.
var alwaysRemote = map[string]bool{
	"curl_exec":               true,
	"curl_multi_getcontent":   true,
	"wp_remote_get":           true,
	"wp_remote_retrieve_body": true,
	"wp_remote_post":          true,
	"wp_remote_request":       true,
	"wp_safe_remote_get":      true,
	"wp_safe_remote_post":     true,
	"wp_safe_remote_request":  true,
	"fsockopen":               true,
	"pfsockopen":              true,
	"stream_socket_client":    true,
}

// dualUse functions return either local or remote content, so their argument
// decides. file returns the content as a list of lines.
//
// fread, fgets and stream_get_contents are deliberately excluded:
// they take a stream resource, never a path, so their argument carries no
// locality signal. readfile is excluded because it returns a byte count, not
// the content it writes, so no fetched bytes can flow from its return value;
// see bufferedResponses for what it prints.
// For stream readers, the acquiring fopen or fsockopen call is already the
// source and its tainted handle carries through the expression.
var dualUse = map[string]bool{
	"file":              true,
	"file_get_contents": true,
	"fopen":             true,
}

// remoteSchemes mark an argument as remote. Only php://input is intrinsically
// request-controlled; php://memory, php://temp and local php://filter resources
// are not remote sources. A filter around a remote resource still contains its
// nested remote scheme and is classified accordingly.
var remoteSchemes = []string{"http://", "https://", "ftp://", "ftps://", "php://input", "data://"}

// These are the specific PHP and CMS constructs whose result is known to be a
// local path. Arbitrary constants and calls remain undecidable: their runtime
// value can be a remote URL.
//
// Every supported CMS defines filesystem path constants during bootstrap, and
// all of them compile templates or caches by writing generated PHP under one
// of those paths and including it afterwards. Without the constant, that read
// is undecidable, the generated file looks remotely acquired, and the include
// reports as remote execution on a stock installation. The constants come
// from the supported CMS table so a CMS declared there cannot be missing here.
var (
	localPathConstants = buildLocalPathConstants(cms.All())
	localPathResults   = map[string]bool{
		"get_template_directory": true,
		"realpath":               true,
		"sys_get_temp_dir":       true,
	}
	// pathTransforms map to the name of the parameter that holds the path.
	pathTransforms = map[string]string{
		"dirname":         "path",
		"plugin_dir_path": "file",
	}
)

type locality uint8

const (
	localityUnknown locality = iota
	localityLocal
	localityRemote
)

// sourceGrades grades a call of this scope, using what is known about its path
// from the rest of the file. Resolution only raises: a call it says nothing
// about keeps the grade its own argument gives it.
func (f *scopeFacts) sourceGrades(call *ast.ExprFunctionCall) (gradeSet, bool) {
	var set gradeSet
	if span, ok := spanOf(call); ok {
		set = f.fetches[span]
	}
	if direct, ok := sourceGrade(call); ok {
		set.add(setOf(direct))
	}
	return set, !set.isEmpty()
}

// sourceGrade reports whether a call acquires remote content, how firmly
// that was shown, and on what basis, judging by the call alone.
func sourceGrade(call *ast.ExprFunctionCall) (grade, bool) {
	name := calleeName(call.Function)
	if alwaysRemote[name] {
		return directGrade(ConfidenceHigh, BasisAlwaysRemote), true
	}
	if !dualUse[name] {
		return grade{}, false
	}
	return pathGrade(call.Args)
}

// pathGrade grades content read from the path a call gets as its first
// argument, unless that path is certainly local.
func pathGrade(args []ast.Vertex) (grade, bool) {
	unresolved := directGrade(ConfidenceLow, BasisUnresolved)
	path, certain := boundArg(args, 0, "filename")
	if !certain {
		return unresolved, true
	}
	switch argLocality(path[0]) {
	case localityLocal:
		return grade{}, false
	case localityRemote:
		return directGrade(ConfidenceHigh, BasisLiteral), true
	}
	return unresolved, true
}

// argLocality classifies an argument by shape. Literal text and
// concatenations of literals are decidable; anything else is unknown.
func argLocality(arg ast.Vertex) locality {
	text, decidable := staticText(arg)
	if hasRemoteScheme(text) {
		return localityRemote
	}
	if !decidable {
		return localityUnknown
	}
	if strings.HasPrefix(text, "/") || strings.HasPrefix(text, "./") ||
		strings.HasPrefix(text, "../") {
		return localityLocal
	}
	if text != "" {
		return localityLocal
	}
	return localityUnknown
}

func hasRemoteScheme(text string) bool {
	lower := strings.ToLower(text)
	return slices.ContainsFunc(remoteSchemes, func(scheme string) bool { return strings.Contains(lower, scheme) })
}

// staticText folds an expression to text when every part is statically known.
// Known fragments survive an undecidable concatenation so a literal scheme can
// still prove remoteness; arbitrary constants and calls stay undecidable.
//
// Recursion is depth-bounded because this is the one place the package
// recurses over attacker-controlled structure, and a Go stack overflow is
// fatal: recover() cannot catch it. Exceeding the bound yields "undecidable",
// which degrades to a reduced-confidence source rather than a wrong answer.
func staticText(n ast.Vertex) (string, bool) { return staticTextAt(n, 0) }

func staticTextAt(n ast.Vertex, depth int) (string, bool) {
	if depth >= maxAnalysisDepth {
		return "", false
	}
	switch v := n.(type) {
	case *ast.ScalarString:
		raw := string(v.Value)
		if len(raw) < 2 || raw[0] != raw[len(raw)-1] || (raw[0] != '\'' && raw[0] != '"') {
			return raw, false
		}
		text := raw[1 : len(raw)-1]
		// Double-quoted PHP strings interpret hex, octal and other escapes.
		// Keeping visible fragments lets a literal scheme still prove remote,
		// but an escape makes the complete runtime text undecidable.
		if raw[0] == '"' && strings.ContainsRune(text, '\\') {
			return text, false
		}
		return text, true
	case *ast.ExprBinaryConcat:
		left, okL := staticTextAt(v.Left, depth+1)
		right, okR := staticTextAt(v.Right, depth+1)
		// Preserve known literal fragments even when another fragment is
		// dynamic. Separate undecidable pieces so two fragments cannot invent
		// a scheme across an unknown runtime value.
		if !okL || !okR {
			return left + "\x00" + right, false
		}
		return left + right, true
	case *ast.ExprBrackets:
		return staticTextAt(v.Expr, depth+1)
	case *ast.ExprConstFetch:
		name := calleeName(v.Const)
		if localPathConstants[name] {
			return name, true
		}
		return "", false
	case *ast.ExprFunctionCall:
		name := calleeName(v.Function)
		if localPathResults[name] {
			return name, true
		}
		param, ok := pathTransforms[name]
		if !ok {
			return "", false
		}
		path, certain := boundArg(v.Args, 0, param)
		if !certain {
			return "", false
		}
		return staticTextAt(path[0], depth+1)
	case *ast.ScalarMagicConstant:
		return strings.ToLower(string(v.Value)), true
	}
	return "", false
}
