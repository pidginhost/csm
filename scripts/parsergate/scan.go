package main

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/sourcewalk"
)

// span is where a parser stands in its file.
type span struct {
	file       string
	start, end position
}

type position struct{ line, column int }

type sources struct {
	// parsers can hold several spans for one name, one for each platform.
	parsers map[string][]span
	targets map[string]bool
}

var parserName = regexp.MustCompile(`^(?i:parse|decode|unmarshal|split|extract|tokeni[sz]e|lex|unescape|unquote|deobfuscate)`)

// decoders are the calls that turn bytes into something else. A function that
// makes one is a parser whatever its name is.
var decoders = map[string][]string{
	"archive/tar":                        {"NewReader"},
	"archive/zip":                        {"NewReader", "OpenReader"},
	"bufio":                              {"NewReader", "NewReaderSize", "NewScanner"},
	"compress/bzip2":                     {"NewReader"},
	"compress/flate":                     {"NewReader"},
	"compress/gzip":                      {"NewReader"},
	"compress/zlib":                      {"NewReader"},
	"encoding/gob":                       {"NewDecoder"},
	"encoding/binary":                    {"Read", "Decode"},
	"encoding/csv":                       {"NewReader"},
	"encoding/json":                      {"NewDecoder", "Unmarshal"},
	"encoding/json/jsontext":             {"NewDecoder"},
	"encoding/json/v2":                   {"Unmarshal", "UnmarshalDecode", "UnmarshalRead"},
	"encoding/xml":                       {"NewDecoder", "Unmarshal"},
	"golang.org/x/net/html":              {"NewTokenizer", "Parse", "ParseFragment"},
	"go.yaml.in/yaml/v3":                 {"NewDecoder", "Unmarshal"},
	"gopkg.in/yaml.v2":                   {"NewDecoder", "Unmarshal", "UnmarshalStrict"},
	"gopkg.in/yaml.v3":                   {"NewDecoder", "Unmarshal"},
	"mime":                               {"ParseMediaType"},
	"net/http":                           {"ReadRequest", "ReadResponse"},
	"mime/multipart":                     {"NewReader"},
	"net/mail":                           {"ReadMessage", "ParseAddress", "ParseAddressList"},
	"net/url":                            {"ParseQuery", "ParseRequestURI", "QueryUnescape", "PathUnescape"},
	"github.com/klauspost/compress/zstd": {"NewReader"},
}

// scan finds the parsers under internal and cmd, and every fuzz target there.
func scan(tree fs.FS) (sources, error) {
	found := sources{parsers: map[string][]span{}, targets: map[string]bool{}}
	for _, top := range []string{"internal", "cmd"} {
		if _, err := fs.Stat(tree, top); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		err := fs.WalkDir(tree, top, sourcewalk.IgnoreVanished(top, func(name string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case d.IsDir() && d.Name() == "testdata":
				return fs.SkipDir
			case d.IsDir() || !strings.HasSuffix(name, ".go"):
				return nil
			}
			return found.file(tree, name)
		}))
		if err != nil {
			return sources{}, err
		}
	}
	return found, nil
}

func (found sources) file(tree fs.FS, name string) error {
	data, err := fs.ReadFile(tree, name)
	if err != nil {
		return err
	}
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, name, data, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	pkg := path.Dir(name) + "."
	if strings.HasSuffix(name, "_test.go") {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && isFuzzTarget(fn, file.Imports) {
				found.targets[pkg+fn.Name.Name] = true
			}
		}
		return nil
	}
	imports := decoderImports(file)
	add := func(symbol string, node ast.Node) {
		start, end := set.Position(node.Pos()), set.Position(node.End())
		at := span{name, position{start.Line, start.Column}, position{end.Line, end.Column}}
		found.parsers[pkg+symbol] = append(found.parsers[pkg+symbol], at)
	}
	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			// Named types can wrap readers. A parser can also read a file
			// directly or consume input stored on its receiver.
			if decl.Body == nil {
				continue
			}
			input := decl.Type.Params.NumFields() > 0 || len(decl.Body.List) > 0
			if input && parserName.MatchString(decl.Name.Name) || decodes(decl.Body, imports) {
				add(receiver(decl)+decl.Name.Name, decl.Body)
			}
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				value, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if len(value.Values) > len(value.Names) {
					return errors.New(name + ": more values than names")
				}
				for i, expr := range value.Values {
					name := value.Names[i].Name
					_, literal := ast.Unparen(expr).(*ast.FuncLit)
					if literal && parserName.MatchString(name) || decodes(expr, imports) {
						add(name, expr)
					}
				}
			}
		}
	}
	return nil
}

func isFuzzTarget(fn *ast.FuncDecl, imports []*ast.ImportSpec) bool {
	if fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Fuzz") || len(fn.Type.Params.List) != 1 {
		return false
	}
	first, _ := utf8.DecodeRuneInString(strings.TrimPrefix(fn.Name.Name, "Fuzz"))
	if unicode.IsLower(first) || fn.Type.Params.NumFields() != 1 || fn.Type.Results.NumFields() != 0 {
		return false
	}
	ptr, ok := fn.Type.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	for _, spec := range imports {
		if full, err := strconv.Unquote(spec.Path.Value); err != nil || full != "testing" {
			continue
		}
		name := "testing"
		if spec.Name != nil {
			name = spec.Name.Name
		}
		switch typ := ast.Unparen(ptr.X).(type) {
		case *ast.SelectorExpr:
			pkg, ok := typ.X.(*ast.Ident)
			if ok && pkg.Name == name && typ.Sel.Name == "F" {
				return true
			}
		case *ast.Ident:
			if name == "." && typ.Name == "F" {
				return true
			}
		}
	}
	return false
}

func receiver(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	kind := fn.Recv.List[0].Type
	for {
		switch x := kind.(type) {
		case *ast.StarExpr:
			kind = x.X
		case *ast.ParenExpr:
			kind = x.X
		case *ast.IndexExpr:
			kind = x.X
		case *ast.IndexListExpr:
			kind = x.X
		case *ast.Ident:
			return x.Name + "."
		default:
			return ""
		}
	}
}

// decoderImports maps the local name of each decoder package to its calls.
func decoderImports(file *ast.File) map[string][]string {
	names := map[string][]string{}
	for _, spec := range file.Imports {
		full, err := strconv.Unquote(spec.Path.Value)
		calls := decoders[full]
		if err != nil || calls == nil {
			continue
		}
		local := path.Base(full)
		switch full {
		case "gopkg.in/yaml.v3", "gopkg.in/yaml.v2", "go.yaml.in/yaml/v3":
			local = "yaml"
		case "encoding/json/v2":
			local = "json"
		}
		if spec.Name != nil {
			local = spec.Name.Name
		}
		names[local] = append(names[local], calls...)
	}
	return names
}

func decodes(node ast.Node, imports map[string][]string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := x.X.(*ast.Ident); ok && slices.Contains(imports[pkg.Name], x.Sel.Name) {
				found = true
			}
		case *ast.CallExpr:
			switch fn := ast.Unparen(x.Fun).(type) {
			case *ast.Ident:
				found = slices.Contains(imports["."], fn.Name)
			case *ast.SelectorExpr:
				// The decoder may be constructed by a caller in another file.
				found = fn.Sel.Name == "Decode" || fn.Sel.Name == "Unmarshal" && len(x.Args) > 0
			}
		}
		return !found
	})
	return found
}
