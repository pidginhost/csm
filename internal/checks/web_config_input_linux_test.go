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
	for _, tc := range []struct {
		name string
		// setup builds the unsafe source under conf and returns the include
		// target relative to conf and the paths given a tenant owner.
		setup func(t *testing.T, conf string) (include string, foreign []string)
	}{
		{"tenant-writable file", func(t *testing.T, conf string) (string, []string) {
			mustChmod(t, writeRewriteFile(t, conf, "conf.d/bad.conf", "bad;\n"), 0o666)
			return "conf.d/bad.conf", nil
		}},
		{"tenant-owned file", func(t *testing.T, conf string) (string, []string) {
			return "conf.d/bad.conf", []string{writeRewriteFile(t, conf, "conf.d/bad.conf", "bad;\n")}
		}},
		{"tenant-writable glob parent", func(t *testing.T, conf string) (string, []string) {
			writeRewriteFile(t, conf, "open/bad.conf", "bad;\n")
			mustChmod(t, filepath.Join(conf, "open"), 0o777)
			return "open/*.conf", nil
		}},
		{"tenant-writable ancestor", func(t *testing.T, conf string) (string, []string) {
			writeRewriteFile(t, conf, "open/sub/bad.conf", "bad;\n")
			mustChmod(t, filepath.Join(conf, "open"), 0o775)
			return "open/sub/bad.conf", nil
		}},
		{"foreign link", func(t *testing.T, conf string) (string, []string) {
			writeRewriteFile(t, conf, "sites-available/bad.conf", "bad;\n")
			link := filepath.Join(conf, "sites-enabled", "bad.conf")
			mustSymlink(t, "../sites-available/bad.conf", link)
			return "sites-enabled/*.conf", []string{link}
		}},
		{"writable target ancestor", func(t *testing.T, conf string) (string, []string) {
			writeRewriteFile(t, conf, "sites-available/bad.conf", "bad;\n")
			mustChmod(t, filepath.Join(conf, "sites-available"), 0o775)
			mustSymlink(t, "../sites-available/bad.conf", filepath.Join(conf, "sites-enabled", "bad.conf"))
			return "sites-enabled/bad.conf", nil
		}},
		{"tenant-owned target", func(t *testing.T, conf string) (string, []string) {
			target := writeRewriteFile(t, conf, "sites-available/bad.conf", "bad;\n")
			mustSymlink(t, "../sites-available/bad.conf", filepath.Join(conf, "sites-enabled", "bad.conf"))
			return "sites-enabled/bad.conf", []string{target}
		}},
		{"linked directory", func(t *testing.T, conf string) (string, []string) {
			writeRewriteFile(t, conf, "real/bad.conf", "bad;\n")
			mustSymlink(t, "real", filepath.Join(conf, "linked"))
			return "linked/bad.conf", nil
		}},
		{"fifo", func(t *testing.T, conf string) (string, []string) {
			if err := os.MkdirAll(filepath.Join(conf, "conf.d"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(filepath.Join(conf, "conf.d", "bad.conf"), 0o644); err != nil {
				t.Fatal(err)
			}
			return "conf.d/*.conf", nil
		}},
		{"link cycle", func(t *testing.T, conf string) (string, []string) {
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
				if !slices.Contains(got, reader.good) || slices.Contains(got, "bad") || slices.Contains(got, "bad;") {
					t.Errorf("read %q, want the sibling only", got)
				}
				if len(issues) != 1 || issues[0].File != main || issues[0].Line != 1 ||
					!strings.HasPrefix(issues[0].Reason, "untrusted: ") {
					t.Fatalf("issues = %+v, want one untrusted refusal on line 1", issues)
				}
			})
		}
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
			want := []webConfigIssue{{File: main, Target: main}}
			if len(issues) == 1 {
				want[0].Reason = issues[0].Reason
			}
			if len(got) != 0 || !reflect.DeepEqual(issues, want) || !strings.HasPrefix(want[0].Reason, "untrusted: ") {
				t.Fatalf("got %q, issues %+v", got, issues)
			}
		})
	}
}

// A file swapped in between the pinned lookup and the open is refused, even
// when the replacement is itself trusted.
func TestTrustedWebConfigInputRefusesReplacementDuringOpen(t *testing.T) {
	for name, run := range map[string]webConfigReaderRun{"nginx": nginxReaderRun, "apache": apacheReaderRun} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			target := writeRewriteFile(t, root, "site.conf", "original;\n")
			swap := writeRewriteFile(t, root, "swap.conf", "swapped;\n")
			writeRewriteFile(t, root, "good.conf", "good;\n")
			text := "include site.conf;\ninclude good.conf;\n"
			if name == "apache" {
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
			if !swapped || len(got) != 1 || !strings.HasPrefix(got[0], "good") || len(issues) != 1 ||
				issues[0].Line != 1 || !strings.HasPrefix(issues[0].Reason, "untrusted: ") ||
				!strings.Contains(issues[0].Reason, "replaced") {
				t.Fatalf("got %q, issues %+v", got, issues)
			}
		})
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
