//go:build linux

package checks

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// trustWebConfigTree models root ownership for a temporary tree: the current
// user stands in for root, strict ancestors of root stand in for root-owned
// system directories, and every path in foreign gets a tenant owner. The
// production rule still judges the modelled metadata.
func trustWebConfigTree(t *testing.T, root string, foreign ...string) {
	t.Helper()
	uid := uint32(os.Geteuid())
	prev := webConfigTrust
	t.Cleanup(func() { webConfigTrust = prev })
	webConfigTrust = func(path string, st *syscall.Stat_t) error {
		model := *st
		switch {
		case slices.Contains(foreign, path):
			model.Uid = 65534
		case path == "/" || strings.HasPrefix(root, path+"/"):
			model.Uid, model.Mode = 0, model.Mode&^0o022
		case model.Uid == uid:
			model.Uid = 0
		}
		return webConfigRootOwned(path, &model)
	}
}

// webConfigReaderRun reads main with one of the two production readers and
// returns the directive names or line texts plus the issues found.
type webConfigReaderRun func(in webConfigInput, main string) ([]string, []webConfigIssue)

func nginxReaderRun(in webConfigInput, main string) ([]string, []webConfigIssue) {
	got, issues := nginxDirectivesFrom(in, main)
	return nginxNames(got), issues
}

func apacheReaderRun(in webConfigInput, main string) ([]string, []webConfigIssue) {
	got := assembleApacheConfigFrom(in, main)
	return assembledText(got.Lines), got.Issues
}

func webConfigIssueRows(issues []webConfigIssue) []string {
	var rows []string
	for _, i := range issues {
		reason, _, _ := strings.Cut(i.Reason, ":")
		rows = append(rows, filepath.Base(i.File)+":"+strconv.Itoa(i.Line)+":"+reason)
	}
	return rows
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func mustChmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// Enabled-site links into a trusted tree are followed, relative or absolute.
func TestTrustedWebConfigInputFollowsTrustedSiteLinks(t *testing.T) {
	for _, tc := range []struct {
		name, main string
		run        webConfigReaderRun
		want       []string
	}{
		{"nginx", "include sites-enabled/*;\n", nginxReaderRun, []string{"a", "b"}},
		{"apache", "IncludeOptional sites-enabled/*\n", apacheReaderRun, []string{"a;", "b;"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			conf := filepath.Join(root, "etc", "web")
			main := writeRewriteFile(t, conf, "main.conf", tc.main)
			writeRewriteFile(t, conf, "sites-available/a.conf", "a;\n")
			writeRewriteFile(t, conf, "sites-available/b.conf", "b;\n")
			mustSymlink(t, "../sites-available/a.conf", filepath.Join(conf, "sites-enabled", "a.conf"))
			mustSymlink(t, filepath.Join(conf, "sites-available", "b.conf"), filepath.Join(conf, "sites-enabled", "b.conf"))
			trustWebConfigTree(t, root)
			got, issues := tc.run(newTrustedWebConfigInput(), main)
			if !reflect.DeepEqual(got, tc.want) || len(issues) != 0 {
				t.Fatalf("got %q, issues %+v", got, issues)
			}
		})
	}
}

// A source a tenant could steer is refused on the including line and never
// read; the valid sibling after it still is.
func TestTrustedWebConfigInputRefusesUnsafeSources(t *testing.T) {
	const writable = "group or other writable"
	const foreignOwner = "owned by uid 65534"
	for _, tc := range []struct {
		name, target, refused, reason string
		// setup builds the unsafe source under conf and returns the include
		// target relative to conf and the paths given a tenant owner.
		setup func(t *testing.T, conf string) (include string, foreign []string)
	}{
		{"tenant-writable file", "conf.d/bad.conf", "conf.d/bad.conf", writable, func(t *testing.T, conf string) (string, []string) {
			mustChmod(t, writeRewriteFile(t, conf, "conf.d/bad.conf", "bad;\n"), 0o666)
			return "conf.d/bad.conf", nil
		}},
		{"tenant-owned file", "conf.d/bad.conf", "conf.d/bad.conf", foreignOwner, func(t *testing.T, conf string) (string, []string) {
			return "conf.d/bad.conf", []string{writeRewriteFile(t, conf, "conf.d/bad.conf", "bad;\n")}
		}},
		{"tenant-writable glob parent", "open/*.conf", "open", writable, func(t *testing.T, conf string) (string, []string) {
			writeRewriteFile(t, conf, "open/bad.conf", "bad;\n")
			mustChmod(t, filepath.Join(conf, "open"), 0o777)
			return "open/*.conf", nil
		}},
		{"tenant-writable ancestor", "open/sub/bad.conf", "open", writable, func(t *testing.T, conf string) (string, []string) {
			writeRewriteFile(t, conf, "open/sub/bad.conf", "bad;\n")
			mustChmod(t, filepath.Join(conf, "open"), 0o775)
			return "open/sub/bad.conf", nil
		}},
		{"foreign link", "sites-enabled/bad.conf", "sites-enabled/bad.conf", foreignOwner, func(t *testing.T, conf string) (string, []string) {
			writeRewriteFile(t, conf, "sites-available/bad.conf", "bad;\n")
			link := filepath.Join(conf, "sites-enabled", "bad.conf")
			mustSymlink(t, "../sites-available/bad.conf", link)
			return "sites-enabled/*.conf", []string{link}
		}},
		{"writable target ancestor", "sites-enabled/bad.conf", "sites-available", writable, func(t *testing.T, conf string) (string, []string) {
			writeRewriteFile(t, conf, "sites-available/bad.conf", "bad;\n")
			mustChmod(t, filepath.Join(conf, "sites-available"), 0o775)
			mustSymlink(t, "../sites-available/bad.conf", filepath.Join(conf, "sites-enabled", "bad.conf"))
			return "sites-enabled/bad.conf", nil
		}},
		{"tenant-owned target", "sites-enabled/bad.conf", "sites-available/bad.conf", foreignOwner, func(t *testing.T, conf string) (string, []string) {
			target := writeRewriteFile(t, conf, "sites-available/bad.conf", "bad;\n")
			mustSymlink(t, "../sites-available/bad.conf", filepath.Join(conf, "sites-enabled", "bad.conf"))
			return "sites-enabled/bad.conf", []string{target}
		}},
		{"linked directory", "linked/bad.conf", "linked", "linked directory", func(t *testing.T, conf string) (string, []string) {
			writeRewriteFile(t, conf, "real/bad.conf", "bad;\n")
			mustSymlink(t, "real", filepath.Join(conf, "linked"))
			return "linked/bad.conf", nil
		}},
		{"dangling glob parent", "linked/*.conf", "linked", "linked directory", func(t *testing.T, conf string) (string, []string) {
			mustSymlink(t, "missing", filepath.Join(conf, "linked"))
			return "linked/*.conf", nil
		}},
		{"link to current directory", "linked", "linked", "linked directory", func(t *testing.T, conf string) (string, []string) {
			mustSymlink(t, ".", filepath.Join(conf, "linked"))
			return "linked", nil
		}},
		{"link to directory", "linked", "linked", "linked directory", func(t *testing.T, conf string) (string, []string) {
			writeRewriteFile(t, conf, "real/bad.conf", "bad;\n")
			mustSymlink(t, "real", filepath.Join(conf, "linked"))
			return "linked", nil
		}},
		{"fifo", "conf.d/bad.conf", "conf.d/bad.conf", "special file", func(t *testing.T, conf string) (string, []string) {
			if err := os.MkdirAll(filepath.Join(conf, "conf.d"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(filepath.Join(conf, "conf.d", "bad.conf"), 0o644); err != nil {
				t.Fatal(err)
			}
			return "conf.d/*.conf", nil
		}},
		{"link cycle", "loop/a.conf", "loop/a.conf", "link loop", func(t *testing.T, conf string) (string, []string) {
			mustSymlink(t, "b.conf", filepath.Join(conf, "loop", "a.conf"))
			mustSymlink(t, "a.conf", filepath.Join(conf, "loop", "b.conf"))
			return "loop/a.conf", nil
		}},
	} {
		for _, reader := range []struct {
			name string
			run  webConfigReaderRun
			good string
		}{
			{"nginx", nginxReaderRun, "good"},
			{"apache", apacheReaderRun, "good;"},
		} {
			t.Run(tc.name+"/"+reader.name, func(t *testing.T) {
				root := t.TempDir()
				conf := filepath.Join(root, "etc", "web")
				writeRewriteFile(t, conf, "good.conf", "good;\n")
				include, foreign := tc.setup(t, conf)
				text := "include " + include + ";\ninclude good.conf;\n"
				if reader.name == "apache" {
					text = "Include " + filepath.Join(conf, include) + "\nInclude " + filepath.Join(conf, "good.conf") + "\n"
				}
				main := writeRewriteFile(t, conf, "main.conf", text)
				trustWebConfigTree(t, root, foreign...)
				got, issues := reader.run(newTrustedWebConfigInput(), main)
				if !slices.Equal(got, []string{reader.good}) {
					t.Errorf("read %q, want the sibling only", got)
				}
				want := webConfigIssue{File: main, Line: 1, Target: filepath.Join(conf, tc.target),
					Reason: "untrusted: " + filepath.Join(conf, tc.refused) + ": " + tc.reason}
				if !slices.Equal(issues, []webConfigIssue{want}) {
					t.Fatalf("issues = %+v, want %+v", issues, want)
				}
			})
		}
	}
}

// An optional absence is trustworthy only when a tenant cannot create or
// hide a match. The audit readers must still see what the server sees.
func TestWebConfigWritableIncludeDirectory(t *testing.T) {
	apacheAudit := func(path string) ([]string, bool) {
		lines, complete := assembleApacheConfigWithStatus(path)
		return assembledText(lines), complete
	}
	nginxAudit := func(path string) ([]string, bool) {
		directives, complete := nginxDirectives(path)
		return nginxNames(directives), complete
	}
	for _, tc := range []struct {
		name, directive, target, good, added string
		run                                  webConfigReaderRun
		audit                                func(string) ([]string, bool)
	}{
		{"apache literal", "IncludeOptional open/missing.conf", "open/missing.conf", "good;", "added;", apacheReaderRun, apacheAudit},
		{"apache glob", "IncludeOptional open/*.conf", "open/*.conf", "good;", "added;", apacheReaderRun, apacheAudit},
		{"nginx glob", "include open/*.conf;", "open/*.conf", "good", "added", nginxReaderRun, nginxAudit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			open := filepath.Join(root, "open")
			if err := os.Mkdir(open, 0o755); err != nil {
				t.Fatal(err)
			}
			mustChmod(t, open, 0o777)
			main := writeRewriteFile(t, root, "main.conf", tc.directive+"\ngood;\n")
			trustWebConfigTree(t, root)
			want := webConfigIssue{File: main, Line: 1, Target: filepath.Join(root, tc.target),
				Reason: "untrusted: " + open + ": group or other writable"}
			for _, present := range []bool{false, true} {
				auditWant := []string{tc.good}
				if present {
					writeRewriteFile(t, open, "missing.conf", "added;\n")
					auditWant = []string{tc.added, tc.good}
				}
				got, issues := tc.run(newTrustedWebConfigInput(), main)
				if !slices.Equal(got, []string{tc.good}) || !slices.Equal(issues, []webConfigIssue{want}) {
					t.Errorf("present=%t: discovery got %q, issues %+v, want only sibling and %+v", present, got, issues, want)
				}
				got, complete := tc.audit(main)
				if !slices.Equal(got, auditWant) || !complete {
					t.Errorf("present=%t: audit got %q, complete=%t, want %q and complete", present, got, complete, auditWant)
				}
			}
		})
	}
}

// Apache opens a literal component verbatim even after a wildcard.
func TestTrustedApacheGlobLiteralComponent(t *testing.T) {
	for _, name := range []string{`conf\edge`, "conf[edge"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			pattern := "site-*/" + name + "/*.conf"
			dir := filepath.Join(root, "site-a", name)
			writeRewriteFile(t, root, "site-a/confedge/wrong.conf", "wrong;\n")
			writeRewriteFile(t, dir, "one.conf", "one;\n")
			main := writeRewriteFile(t, root, "main.conf", "IncludeOptional "+pattern+"\ngood;\n")
			trustWebConfigTree(t, root)
			in := newTrustedWebConfigInput()
			got, issues := apacheReaderRun(in, main)
			if !slices.Equal(got, []string{"one;", "good;"}) || len(issues) != 0 {
				t.Errorf("trusted: got %q, issues %+v", got, issues)
			}
			mustChmod(t, dir, 0o777)
			got, issues = apacheReaderRun(in, main)
			want := webConfigIssue{File: main, Line: 1, Target: filepath.Join(root, pattern),
				Reason: "untrusted: " + dir + ": group or other writable"}
			if !slices.Equal(got, []string{"good;"}) || !slices.Equal(issues, []webConfigIssue{want}) {
				t.Errorf("writable: got %q, issues %+v, want only sibling and %+v", got, issues, want)
			}
		})
	}
}

// ReadDir omits dot entries. A literal step after a wildcard still leads
// to a directory whose owner and permissions control the next match.
func TestTrustedNginxGlobDirectorySteps(t *testing.T) {
	for _, tc := range []struct{ pattern, dir string }{
		{"site-*/./open/*.conf", "site-a/open"},
		{"site-*/../open/*.conf", "open"},
		{"site-*/.[.]/open/*.conf", "open"},
		{`site-*/\../open/*.conf`, "open"},
		{"site-*/.*/open/*.conf", "open"},
		{"site-*//open/*.conf", "site-a/open"},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "site-a"), 0o755); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, tc.dir)
			writeRewriteFile(t, dir, "one.conf", "one;\n")
			main := writeRewriteFile(t, root, "main.conf", "include "+tc.pattern+";\ngood;\n")
			trustWebConfigTree(t, root)
			in := newTrustedWebConfigInput()
			got, issues := nginxReaderRun(in, main)
			if !slices.Equal(got, []string{"one", "good"}) || len(issues) != 0 {
				t.Errorf("trusted: got %q, issues %+v", got, issues)
			}
			mustChmod(t, dir, 0o777)
			got, issues = nginxReaderRun(in, main)
			want := webConfigIssue{File: main, Line: 1, Target: root + "/" + tc.pattern,
				Reason: "untrusted: " + dir + ": group or other writable"}
			if !slices.Equal(got, []string{"good"}) || !slices.Equal(issues, []webConfigIssue{want}) {
				t.Errorf("writable: got %q, issues %+v, want only sibling and %+v", got, issues, want)
			}
		})
	}
}

// An empty writable branch makes the glob incomplete even when another
// branch supplies a valid match.
func TestTrustedWebConfigPartialGlob(t *testing.T) {
	for _, tc := range []struct {
		name, directive, want string
		run                   webConfigReaderRun
	}{
		{"apache", "IncludeOptional site-*/*.conf", "good;", apacheReaderRun},
		{"nginx", "include site-*/*.conf;", "good", nginxReaderRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			open := filepath.Join(root, "site-a")
			if err := os.Mkdir(open, 0o755); err != nil {
				t.Fatal(err)
			}
			mustChmod(t, open, 0o777)
			writeRewriteFile(t, root, "site-b/good.conf", "good;\n")
			main := writeRewriteFile(t, root, "main.conf", tc.directive+"\n")
			trustWebConfigTree(t, root)
			got, issues := tc.run(newTrustedWebConfigInput(), main)
			want := webConfigIssue{File: main, Line: 1, Target: filepath.Join(root, "site-*/*.conf"),
				Reason: "untrusted: " + open + ": group or other writable"}
			if !slices.Equal(got, []string{tc.want}) || !slices.Equal(issues, []webConfigIssue{want}) {
				t.Fatalf("got %q, issues %+v, want %q and %+v", got, issues, tc.want, want)
			}
		})
	}
}

// An untrusted main file is refused at the file itself, with no line.
func TestTrustedWebConfigInputRefusesUntrustedMainFile(t *testing.T) {
	for name, run := range map[string]webConfigReaderRun{"nginx": nginxReaderRun, "apache": apacheReaderRun} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			main := writeRewriteFile(t, root, "main.conf", "good;\n")
			mustChmod(t, main, 0o646)
			trustWebConfigTree(t, root)
			got, issues := run(newTrustedWebConfigInput(), main)
			want := webConfigIssue{File: main, Target: main, Reason: "untrusted: " + main + ": group or other writable"}
			if len(got) != 0 || !slices.Equal(issues, []webConfigIssue{want}) {
				t.Fatalf("got %q, issues %+v", got, issues)
			}
		})
	}
}

// A file swapped in between the pinned lookup and the open is refused, even
// when the replacement is itself trusted.
func TestTrustedWebConfigInputRefusesReplacementDuringOpen(t *testing.T) {
	for name, run := range map[string]webConfigReaderRun{"nginx": nginxReaderRun, "apache": apacheReaderRun} {
		for _, kind := range []string{"file", "link"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				root := t.TempDir()
				target := writeRewriteFile(t, root, "site.conf", "original;\n")
				swap := writeRewriteFile(t, root, "swap.conf", "swapped;\n")
				if kind == "link" {
					original, replacement := target, swap
					target, swap = filepath.Join(root, "site.link"), filepath.Join(root, "swap.link")
					mustSymlink(t, original, target)
					mustSymlink(t, replacement, swap)
				}
				writeRewriteFile(t, root, "good.conf", "good;\n")
				text := "include " + filepath.Base(target) + ";\ninclude good.conf;\n"
				good := "good"
				if name == "apache" {
					good = "good;"
					text = "Include " + target + "\nInclude " + filepath.Join(root, "good.conf") + "\n"
				}
				main := writeRewriteFile(t, root, "main.conf", text)
				trustWebConfigTree(t, root)
				judge := webConfigTrust
				swapped := false
				webConfigTrust = func(path string, st *syscall.Stat_t) error {
					if path == target && !swapped {
						swapped = true
						if err := os.Rename(swap, target); err != nil {
							t.Fatal(err)
						}
					}
					return judge(path, st)
				}
				got, issues := run(newTrustedWebConfigInput(), main)
				want := webConfigIssue{File: main, Line: 1, Target: target, Reason: "untrusted: " + target + ": replaced during open"}
				if !swapped || !slices.Equal(got, []string{good}) || !slices.Equal(issues, []webConfigIssue{want}) {
					t.Fatalf("swapped=%t, got %q, issues %+v, want %+v", swapped, got, issues, want)
				}
			})
		}
	}
}

// Every failed source is reported where it was included, and the sibling
// after it is still read, through both the audit and the discovery input.
// Only absent literal IncludeOptional targets, empty optional Apache globs
// and empty nginx globs are successful absences.
func TestWebConfigReadersPairFailuresWithSiblings(t *testing.T) {
	chain := func(t *testing.T, conf string, line func(next string) string) {
		for i := 1; i <= apacheIncludeMaxDepth+2; i++ {
			writeRewriteFile(t, conf, "c"+strconv.Itoa(i)+".conf", line(filepath.Join(conf, "c"+strconv.Itoa(i+1)+".conf")))
		}
	}
	depthIssue := "c" + strconv.Itoa(apacheIncludeMaxDepth) + ".conf:1:include depth exceeded"
	dangling := func(t *testing.T, conf string) {
		mustSymlink(t, "missing.conf", filepath.Join(conf, "dangling", "a.conf"))
	}
	empty := func(t *testing.T, conf string) {
		if err := os.MkdirAll(filepath.Join(conf, "empty"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	type failure struct {
		name, directive string
		setup           func(t *testing.T, conf string)
		issues          []string
	}
	for _, reader := range []struct {
		name     string
		run      webConfigReaderRun
		sibling  string
		good     string
		failures []failure
	}{
		{"nginx", nginxReaderRun, "include good.conf;", "good", []failure{
			{"missing literal", "include missing.conf;", nil, []string{"main.conf:1:unreadable"}},
			{"empty glob", "include empty/*.conf;", empty, nil},
			{"absent glob directory", "include absent/*.conf;", nil, nil},
			{"unreadable match", "include dangling/*.conf;", dangling, []string{"main.conf:1:unreadable"}},
			{"invalid pattern", "include [bad;", nil, []string{"main.conf:1:invalid include pattern"}},
			{"invalid syntax", "include bad.conf;", func(t *testing.T, conf string) {
				writeRewriteFile(t, conf, "bad.conf", "bad {\n")
			}, []string{"bad.conf:0:malformed configuration"}},
			{"depth", "include c1.conf;", func(t *testing.T, conf string) {
				chain(t, conf, func(next string) string { return "include " + next + ";\n" })
			}, []string{depthIssue}},
			{"recursion", "include loop.conf;", func(t *testing.T, conf string) {
				writeRewriteFile(t, conf, "loop.conf", "include loop.conf;\n")
			}, []string{"loop.conf:1:include cycle"}},
		}},
		{"apache", apacheReaderRun, "Include %s/good.conf", "good;", []failure{
			{"absent optional literal", "IncludeOptional missing.conf", nil, nil},
			{"absent required literal", "Include missing.conf", nil, []string{"main.conf:1:unreadable"}},
			{"empty optional glob", "IncludeOptional empty/*.conf", empty, nil},
			{"empty required glob", "Include empty/*.conf", empty, []string{"main.conf:1:no include match"}},
			{"unreadable optional match", "IncludeOptional dangling/*.conf", dangling, []string{"main.conf:1:unreadable"}},
			{"invalid pattern", "Include [bad*", nil, []string{"main.conf:1:invalid include pattern"}},
			{"invalid syntax", "Include bad.conf", func(t *testing.T, conf string) {
				writeRewriteFile(t, conf, "bad.conf", "Bad \"quote\n")
			}, []string{"bad.conf:1:malformed directive"}},
			{"depth", "Include c1.conf", func(t *testing.T, conf string) {
				chain(t, conf, func(next string) string { return "Include " + next + "\n" })
			}, []string{depthIssue}},
			{"recursion", "Include loop.conf", func(t *testing.T, conf string) {
				writeRewriteFile(t, conf, "loop.conf", "Include loop.conf\n")
			}, []string{"loop.conf:1:include cycle"}},
		}},
	} {
		for _, f := range reader.failures {
			for _, trusted := range []bool{false, true} {
				name := reader.name + "/" + f.name + "/audit"
				if trusted {
					name = reader.name + "/" + f.name + "/trusted"
				}
				t.Run(name, func(t *testing.T) {
					conf := t.TempDir()
					writeRewriteFile(t, conf, "good.conf", "good;\n")
					if f.setup != nil {
						f.setup(t, conf)
					}
					sibling := strings.Replace(reader.sibling, "%s", conf, 1)
					main := writeRewriteFile(t, conf, "main.conf", f.directive+"\n"+sibling+"\n")
					var in webConfigInput = auditWebConfigInput{}
					if trusted {
						trustWebConfigTree(t, conf)
						in = newTrustedWebConfigInput()
					}
					got, issues := reader.run(in, main)
					if len(got) == 0 || got[len(got)-1] != reader.good {
						t.Errorf("read %q, want the sibling last", got)
					}
					if rows := webConfigIssueRows(issues); !reflect.DeepEqual(rows, f.issues) {
						t.Fatalf("issues = %q (%+v), want %q", rows, issues, f.issues)
					}
				})
			}
		}
	}
}
