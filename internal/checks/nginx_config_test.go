package checks

import (
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func nginxNames(ds []nginxDirective) []string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Name)
	}
	return out
}

// Comments and quoted text never start a directive, and quoted arguments
// keep their escaped characters.
func TestNginxDirectivesSkipCommentsAndQuotes(t *testing.T) {
	text := "# set_real_ip_from 192.0.2.0/24;\nlog_format peer '$remote_addr \\' set_real_ip_from;' \"a;b\";\nhttp { server { listen 80; } }\n"
	got, ok := parseNginxDirectives(text, "nginx.conf")
	if !ok {
		t.Fatal("well-formed text reported as incomplete")
	}
	if names := nginxNames(got); !reflect.DeepEqual(names, []string{"log_format", "http", "server", "listen"}) {
		t.Fatalf("directives = %v", names)
	}
	if args := got[0].Args; !reflect.DeepEqual(args, []string{"peer", "$remote_addr ' set_real_ip_from;", "a;b"}) {
		t.Fatalf("log_format args = %q", args)
	}
}

func TestNginxDirectivesRefuseUnterminatedText(t *testing.T) {
	for _, text := range []string{"http {", "}", "listen 80", "log_format x 'open;", ";", "http { server { }", `"" x;`, `''{}`} {
		got, ok := parseNginxDirectives(text, "nginx.conf")
		if ok {
			t.Errorf("parseNginxDirectives(%q) reported complete", text)
		}
		for _, d := range got {
			if d.Name == "" {
				t.Errorf("parseNginxDirectives(%q) returned a directive without a name", text)
			}
		}
	}
}

// Includes expand in place, relative to the main file's directory, in
// sorted glob order; a glob matching nothing is complete.
func TestNginxDirectivesExpandIncludesInPlace(t *testing.T) {
	dir := t.TempDir()
	writeRewriteFile(t, dir, "conf.d/b.conf", "b_directive;\n")
	writeRewriteFile(t, dir, "conf.d/a.conf", "a_directive;\n")
	main := writeRewriteFile(t, dir, "nginx.conf", "first;\nhttp { include conf.d/*.conf; include empty.d/*; }\nlast;\n")
	got, complete := nginxDirectives(main)
	if !complete {
		t.Fatal("complete tree reported as incomplete")
	}
	if names := nginxNames(got); !reflect.DeepEqual(names, []string{"first", "http", "a_directive", "b_directive", "last"}) {
		t.Fatalf("directives = %v", names)
	}
	if got[2].File != filepath.Join(dir, "conf.d/a.conf") {
		t.Fatalf("included directive names file %q", got[2].File)
	}
}

// Tokens follow nginx: a hash or quote counts only at a token boundary, a
// backslash escapes the next character and only \", \', \\, \t, \r and
// \n decode, "${" stays in a variable, and text glued to a closing quote
// is refused.
func TestNginxDirectivesTokenBoundaries(t *testing.T) {
	for _, tc := range []struct {
		text string
		args []string
	}{
		{"a foo#bar;", []string{"foo#bar"}},
		{`a "x y" 'z';`, []string{"x y", "z"}},
		{`a "q\"q" 'it\'s';`, []string{`q"q`, "it's"}},
		{`a esc\ aped;`, []string{`esc\ aped`}},
		{"a ${host}x;", []string{"${host}x"}},
		{`a tab\tc back\\s other\q;`, []string{"tab\tc", `back\s`, `other\q`}},
		{"a b};", []string{"b}"}},
		{`a "b")suffix;`, []string{"b", ")suffix"}},
	} {
		got, ok := parseNginxDirectives(tc.text, "nginx.conf")
		if !ok || len(got) != 1 || got[0].Name != "a" || !reflect.DeepEqual(got[0].Args, tc.args) {
			t.Errorf("parseNginxDirectives(%q) = %+v, %v; want a %q", tc.text, got, ok, tc.args)
		}
	}
	if got, ok := parseNginxDirectives(`if ($a = "b") { x; }`, "nginx.conf"); !ok || !reflect.DeepEqual(nginxNames(got), []string{"if", "x"}) {
		t.Errorf("if block = %+v, %v", got, ok)
	}
	for _, text := range []string{`a "x"y;`, "a 'open;", `a \`, `a "x"}`} {
		if _, ok := parseNginxDirectives(text, "nginx.conf"); ok {
			t.Errorf("parseNginxDirectives(%q) reported complete", text)
		}
	}
}

// ndRow is the identity of one directive: where it came from and how it
// nests, with parents named by the line of their block.
type ndRow struct {
	Name, File  string
	Line        int
	Module, Ctx string
	Block       bool
	Parent      string // "name@line" of the enclosing block, "" at top level
}

func nginxRows(t *testing.T, ds []nginxDirective) []ndRow {
	t.Helper()
	byID := map[int]nginxDirective{}
	seen := map[int]bool{}
	for _, d := range ds {
		if d.Block != (d.BlockID != 0) {
			t.Fatalf("%+v: Block and BlockID disagree", d)
		}
		if d.Block {
			if seen[d.BlockID] {
				t.Fatalf("duplicate BlockID %d", d.BlockID)
			}
			seen[d.BlockID] = true
			byID[d.BlockID] = d
		}
	}
	var rows []ndRow
	for _, d := range ds {
		parent := ""
		if d.ParentID != 0 {
			p, ok := byID[d.ParentID]
			if !ok {
				t.Fatalf("%+v: ParentID names no block", d)
			}
			parent = p.Name + "@" + strconv.Itoa(p.Line)
		}
		rows = append(rows, ndRow{d.Name, filepath.Base(d.File), d.Line, d.Module, d.Context, d.Block, parent})
	}
	return rows
}

func TestNginxDirectivesBlockIdentity(t *testing.T) {
	dir := t.TempDir()
	writeRewriteFile(t, dir, "snip.conf", "location /s {\n  alias /srv/s;\n}\n")
	writeRewriteFile(t, dir, "sites/x.conf", "server {\n  listen 82;\n}\n")
	main := writeRewriteFile(t, dir, "nginx.conf", strings.Join([]string{
		"http {",
		"  server { listen 80; # server { not_a_block;",
		`    location /a { root /srv/a; location ~ "x{" { return 404; } }`,
		"    include snip.conf; }",
		"  server { listen 81; include snip.conf; } include sites/*.conf;",
		"  log_format x",
		"    'a' \\",
		"    'b';",
		"}",
		"",
	}, "\n"))
	got, issues := nginxDirectivesDetailed(main)
	if len(issues) != 0 {
		t.Fatalf("issues = %+v", issues)
	}
	n, s, x := "nginx.conf", "snip.conf", "x.conf"
	want := []ndRow{
		{"http", n, 1, "", "", true, ""},
		{"server", n, 2, "http", "http", true, "http@1"},
		{"listen", n, 2, "http", "server", false, "server@2"},
		{"location", n, 3, "http", "server", true, "server@2"},
		{"root", n, 3, "http", "location", false, "location@3"},
		{"location", n, 3, "http", "location", true, "location@3"},
		{"return", n, 3, "http", "location", false, "location@3"},
		{"location", s, 1, "http", "server", true, "server@2"},
		{"alias", s, 2, "http", "location", false, "location@1"},
		{"server", n, 5, "http", "http", true, "http@1"},
		{"listen", n, 5, "http", "server", false, "server@5"},
		{"location", s, 1, "http", "server", true, "server@5"},
		{"alias", s, 2, "http", "location", false, "location@1"},
		{"server", x, 1, "http", "http", true, "http@1"},
		{"listen", x, 2, "http", "server", false, "server@1"},
		{"log_format", n, 6, "http", "http", false, "http@1"},
	}
	rows := nginxRows(t, got)
	if !reflect.DeepEqual(rows, want) {
		for i := range rows {
			t.Logf("%d: %+v", i, rows[i])
		}
		t.Fatalf("rows differ")
	}
	// The snippet's two occurrences hang under different servers.
	if got[7].BlockID == got[11].BlockID || got[7].ParentID == got[11].ParentID {
		t.Fatalf("snippet occurrences share identity: %+v %+v", got[7], got[11])
	}
}

func TestNginxDirectivesDetailedIssues(t *testing.T) {
	dir := t.TempDir()
	writeRewriteFile(t, dir, "good.conf", "good;\n")
	writeRewriteFile(t, dir, "bad.conf", "bad {\n")
	writeRewriteFile(t, dir, "a.conf", "include b.conf;\n")
	writeRewriteFile(t, dir, "b.conf", "include a.conf;\n")
	main := writeRewriteFile(t, dir, "nginx.conf", strings.Join([]string{
		"first;",
		"include missing.conf;",
		"include good.conf;",
		"include bad.conf;",
		"include a.conf;",
		"include a b;",
		"include empty/*;",
		"last;",
	}, "\n"))
	got, issues := nginxDirectivesDetailed(main)
	if names := nginxNames(got); !reflect.DeepEqual(names, []string{"first", "good", "bad", "last"}) {
		t.Fatalf("directives = %v", names)
	}
	type row struct {
		File   string
		Line   int
		Reason string
	}
	var rows []row
	for _, i := range issues {
		if i.Target == "" {
			t.Fatalf("issue without target: %+v", i)
		}
		reason, _, _ := strings.Cut(i.Reason, ":")
		rows = append(rows, row{filepath.Base(i.File), i.Line, reason})
	}
	want := []row{
		{"nginx.conf", 2, "unreadable"},
		{"bad.conf", 0, "malformed configuration"},
		{"b.conf", 1, "include cycle"},
		{"nginx.conf", 6, "malformed include"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("issues = %+v", issues)
	}
	if _, complete := nginxDirectives(main); complete {
		t.Fatal("nginxDirectives reported an incomplete tree as complete")
	}

	// Main file unreadable: one issue, no line.
	_, issues = nginxDirectivesDetailed(filepath.Join(dir, "absent.conf"))
	if len(issues) != 1 || issues[0].Line != 0 || issues[0].File != filepath.Join(dir, "absent.conf") {
		t.Fatalf("issues = %+v", issues)
	}
}

func TestNginxDirectivesDepthOverflowIsReported(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i <= apacheIncludeMaxDepth+1; i++ {
		writeRewriteFile(t, dir, "c"+strconv.Itoa(i)+".conf", "d"+strconv.Itoa(i)+";\ninclude c"+strconv.Itoa(i+1)+".conf;\n")
	}
	got, issues := nginxDirectivesDetailed(filepath.Join(dir, "c0.conf"))
	if len(got) != apacheIncludeMaxDepth+1 || len(issues) != 1 || issues[0].Reason != "include depth exceeded" || issues[0].Line != 2 {
		t.Fatalf("got %d directives, issues %+v", len(got), issues)
	}
}
