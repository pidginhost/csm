package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// span is where a parser stands in its file.
type span struct {
	file       string
	start, end int
}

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
	"encoding/csv":                       {"NewReader"},
	"encoding/json":                      {"NewDecoder", "Unmarshal"},
	"encoding/json/jsontext":             {"NewDecoder"},
	"encoding/json/v2":                   {"Unmarshal", "UnmarshalDecode", "UnmarshalRead"},
	"encoding/xml":                       {"NewDecoder", "Unmarshal"},
	"golang.org/x/net/html":              {"NewTokenizer", "Parse", "ParseFragment"},
	"gopkg.in/yaml.v3":                   {"NewDecoder", "Unmarshal"},
	"mime/multipart":                     {"NewReader"},
	"net/mail":                           {"ReadMessage"},
	"net/url":                            {"ParseQuery"},
	"github.com/klauspost/compress/zstd": {"NewReader"},
}

// scan finds the parsers under internal and cmd, and every fuzz target there.
func scan(tree fs.FS) (sources, error) {
	found := sources{parsers: map[string][]span{}, targets: map[string]bool{}}
	for _, top := range []string{"internal", "cmd"} {
		if _, err := fs.Stat(tree, top); err != nil {
			continue
		}
		err := fs.WalkDir(tree, top, func(name string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case d.IsDir() && d.Name() == "testdata":
				return fs.SkipDir
			case d.IsDir() || !strings.HasSuffix(name, ".go"):
				return nil
			}
			return found.file(tree, name)
		})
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
			if fn, ok := decl.(*ast.FuncDecl); ok && isFuzzTarget(fn) {
				found.targets[pkg+fn.Name.Name] = true
			}
		}
		return nil
	}
	imports := decoderImports(file)
	add := func(symbol string, node ast.Node) {
		at := span{name, set.Position(node.Pos()).Line, set.Position(node.End()).Line}
		found.parsers[pkg+symbol] = append(found.parsers[pkg+symbol], at)
	}
	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			if decl.Body != nil && (parserName.MatchString(decl.Name.Name) && takesText(decl.Type) || decodes(decl.Body, imports)) {
				add(receiver(decl)+decl.Name.Name, decl)
			}
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				if value, ok := spec.(*ast.ValueSpec); ok && decodes(value, imports) {
					add(value.Names[0].Name, value)
				}
			}
		}
	}
	return nil
}

func isFuzzTarget(fn *ast.FuncDecl) bool {
	if fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Fuzz") || len(fn.Type.Params.List) != 1 {
		return false
	}
	ptr, ok := fn.Type.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	selector, ok := ptr.X.(*ast.SelectorExpr)
	return ok && selector.Sel.Name == "F"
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
		case "gopkg.in/yaml.v3":
			local = "yaml"
		case "encoding/json/v2":
			local = "json"
		}
		if spec.Name != nil {
			local = spec.Name.Name
		}
		names[local] = calls
	}
	return names
}

func decodes(node ast.Node, imports map[string][]string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		selector, ok := n.(*ast.SelectorExpr)
		if !ok {
			return !found
		}
		if pkg, ok := selector.X.(*ast.Ident); ok {
			for _, call := range imports[pkg.Name] {
				found = found || call == selector.Sel.Name
			}
		}
		return !found
	})
	return found
}

// takesText reports a parameter that can carry unparsed input.
func takesText(fn *ast.FuncType) bool {
	for _, param := range fn.Params.List {
		kind := param.Type
		if list, ok := kind.(*ast.ArrayType); ok {
			kind = list.Elt
		}
		switch x := kind.(type) {
		case *ast.Ident:
			if x.Name == "string" || x.Name == "byte" {
				return true
			}
		case *ast.SelectorExpr:
			if x.Sel.Name == "Reader" || x.Sel.Name == "ReaderAt" || x.Sel.Name == "RawMessage" {
				return true
			}
		}
	}
	return false
}
