package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/safepath"
)

func includedDests(home, path string, budget *filterBudget) []string {
	var dests []string
	for _, e := range expandValiasInclude(nil, ValiasEntry{LocalPart: "bob", Domain: "example.com", Dest: ":include:" + path}, home, budget) {
		dests = append(dests, e.Dest)
	}
	return dests
}

func TestCheckForwardersReadsIncludedLists(t *testing.T) {
	db := withTestStore(t)
	if err := db.SetMetaString("email:fwd_last_refresh", "2026-05-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetAccountOwnerLookupForTest(func(domain string) (string, bool) { return "u", domain == "example.com" }))
	const path = "/etc/valiases/example.com"
	files := map[string]string{
		"/etc/localdomains": "example.com\n",
		path:                "info: :include:/home/u/list\nstaff: \":include:/home/u/staff\"\n",
		"/home/u/list":      "# old: gone@drop.example\nevil@drop.example, sam@example.com\n\"|/home/u/x.sh\"\n",
		"/home/u/staff":     "sam@example.com\n",
	}
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == "/etc/valiases/*" {
				return []string{path}, nil
			}
			return nil, nil
		},
		stat: mtimesByPath(map[string]time.Time{path: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}),
		open: func(name string) (*os.File, error) {
			text, ok := files[name]
			if !ok {
				return nil, os.ErrNotExist
			}
			tmp := filepath.Join(t.TempDir(), "valias")
			if err := os.WriteFile(tmp, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			return os.Open(tmp)
		},
		readFile: func(name string) ([]byte, error) {
			if text, ok := files[name]; ok {
				return []byte(text), nil
			}
			return nil, os.ErrNotExist
		},
	})
	audit := func() []string {
		var got []string
		for _, f := range CheckForwarders(context.Background(), &config.Config{}, nil) {
			if f.FilePath != path || !strings.Contains(f.Details, "Included file: /home/u/list") {
				t.Errorf("finding does not name its files: %+v", f)
			}
			got = append(got, f.Message)
		}
		return got
	}
	const (
		evil = "External forwarder: info@example.com -> evil@drop.example (newly added)"
		pipe = "Pipe forwarder detected: info@example.com -> |/home/u/x.sh"
	)
	if got := audit(); !slices.Equal(got, []string{evil, pipe}) {
		t.Fatalf("first audit = %q", got)
	}
	if got := audit(); !slices.Equal(got, []string{pipe}) {
		t.Fatalf("unchanged list = %q", got)
	}
	// Only the list changes, not the alias file.
	files["/home/u/list"] = "sam@example.com\nnext@drop.example\n"
	if got := audit(); !slices.Equal(got, []string{"External forwarder: info@example.com -> next@drop.example (newly added)"}) {
		t.Fatalf("changed list = %q", got)
	}
}

// The daemon can read more than the account, so an include leads nowhere else.
func TestValiasIncludeStaysUnderHome(t *testing.T) {
	withMockOS(t, realOS{})
	home, outside := t.TempDir(), t.TempDir()
	for _, dir := range []string{home, outside} {
		if err := os.WriteFile(filepath.Join(dir, "list"), []byte("evil@drop.example\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(outside, "list"), filepath.Join(home, "linked")); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"inside": "list", "absolute": filepath.Join(home, "list"),
		"elsewhere": filepath.Join(outside, "list"), "other": outside, "self": "self",
	} {
		if err := os.Symlink(target, filepath.Join(home, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(home, "dir"), 0700); err != nil {
		t.Fatal(err)
	}
	for path, read := range map[string]bool{
		home + "/list": true, home + "/inside": true, " " + home + "/list ": true,
		home + "/absolute": true, home + "/linked": false,
		home + "/elsewhere": false, home + "/other/list": false, home + "/self": false, home + "/dir": false,
		outside + "/list": false, home + "/../" + filepath.Base(outside) + "/list": false, "list": false, "": false,
	} {
		want := "evil@drop.example"
		if !read {
			want = ":include:" + strings.TrimSpace(path)
		}
		budget := newFilterBudget()
		if got := includedDests(home, path, &budget); !slices.Equal(got, []string{want}) {
			t.Errorf("%q = %q, want %q", path, got, want)
		}
	}
	alias := filepath.Join(outside, "home")
	if err := os.Symlink(home, alias); err != nil {
		t.Fatal(err)
	}
	aliased := alias + "/list"
	b := newFilterBudget()
	if got := includedDests(alias, aliased, &b); !slices.Equal(got, []string{valiasInclude + aliased}) {
		t.Errorf("linked account home = %q, want an unchecked include", got)
	}
	budget := newFilterBudget()
	if got := includedDests(home, home+"/missing", &budget); len(got) != 0 {
		t.Errorf("missing file = %q", got)
	}
	if got := includedDests("", home+"/list", &budget); !slices.Equal(got, []string{":include:" + home + "/list"}) {
		t.Errorf("unknown account = %q", got)
	}
	unread := ValiasEntry{Dest: ":include:" + home + "/elsewhere"}
	if !unread.IsExternal(nil) {
		t.Error("an include that was not read counts as local")
	}
}

func TestValiasIncludeCountsRepeatedFindingText(t *testing.T) {
	const list = "one@example.org,two@example.org"
	withMockOS(t, &mockOS{readFile: func(string) ([]byte, error) { return []byte(list), nil }})
	for _, field := range []string{"domain", "path"} {
		path, domain := "/home/u/list", "example.com"
		if field == "domain" {
			domain = strings.Repeat("x", 1024)
		} else {
			path += strings.Repeat("x", 1024)
		}
		e := ValiasEntry{LocalPart: "owner", Domain: domain, Dest: valiasInclude + path}
		b := filterBudget{steps: 10, text: valiasIncludeCost + len(list) + 2*valiasDestOverhead + 1200}
		got := expandValiasInclude(nil, e, "/home/u", &b)
		if len(got) != 2 || got[0].Dest != "one@example.org" || got[1].Dest != e.Dest {
			t.Errorf("%s reused beyond the budget, want one recipient and an unchecked include", field)
		}
	}
}

// Moving a whole directory leaves the list inode and its timestamps intact.
// The original path can even still resolve to it through a replacement link.
func TestValiasIncludeRechecksPinnedParent(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	dir, moved := filepath.Join(home, "dir"), filepath.Join(root, "moved")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "list")
	if err := os.WriteFile(path, []byte("staff@example.org\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target, err := safepath.OpenTarget(home, "dir/list", false)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	base, err := os.Lstat(home)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkMailRead(home, path, base, before, target); err != nil {
		t.Fatalf("stable list: %v", err)
	}
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, dir); err != nil {
		t.Fatal(err)
	}
	if err := checkMailRead(home, path, base, before, target); !errors.Is(err, errFileChanged) {
		t.Fatalf("list moved outside the home: got %v, want a changed file", err)
	}
}

func TestValiasIncludeLimits(t *testing.T) {
	files := map[string]string{
		"/home/u/a":    ":include:/home/u/b\nx@drop.example\n:include:/home/u/a\n",
		"/home/u/b":    "y@drop.example\n:include:/home/u/a\n",
		"/home/u/many": strings.Repeat("a@drop.example\n", 45000),
		"/home/u/big":  strings.Repeat(" ", maxFilterScriptBytes+1),
	}
	for i := 1; i <= maxValiasIncludeDepth; i++ {
		files[fmt.Sprintf("/home/u/%d", i)] = fmt.Sprintf(":include:/home/u/%d\n", i+1)
	}
	last := fmt.Sprintf("/home/u/%d", maxValiasIncludeDepth+1)
	files[last] = "deep@drop.example\n"
	reads := 0
	withMockOS(t, &mockOS{readFile: func(name string) ([]byte, error) {
		reads++
		if text, ok := files[name]; ok {
			return []byte(text), nil
		}
		return nil, os.ErrNotExist
	}})
	for path, want := range map[string][]string{
		"/home/u/a":   {"x@drop.example", "y@drop.example"},
		"/home/u/1":   {":include:" + last},
		"/home/u/2":   {"deep@drop.example"},
		"/home/u/big": {":include:/home/u/big"},
	} {
		budget := newFilterBudget()
		if got := includedDests("/home/u", path, &budget); !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}

	// The aliases of one file share the budget, and none is dropped unseen.
	reads = 0
	budget := newFilterBudget()
	got := includedDests("/home/u", "/home/u/many", &budget)
	if len(got) < 2 || len(got) > 45000 || got[0] != "a@drop.example" || got[len(got)-1] != ":include:/home/u/many" {
		t.Errorf("%d destinations, want a part of the list and the include itself", len(got))
	}
	if got := includedDests("/home/u", "/home/u/a", &budget); reads != 1 || !slices.Equal(got, []string{":include:/home/u/a"}) {
		t.Errorf("%d reads and %q, want no read past the budget", reads, got)
	}
}

func TestParseIncludedList(t *testing.T) {
	for content, want := range map[string][]string{
		"# x@y.example\nbob@example.com":                  {"bob@example.com"},
		"a@b.example, c@d.example\r\n\n e@f.example\n":    {"a@b.example", "c@d.example", "e@f.example"},
		"\"|/bin/x a,b\"\n/dev/null\n":                    {"|/bin/x a,b", "/dev/null"},
		"a@b.example\n:fail: ask x@y.example\nc@d.test\n": {"a@b.example", ":fail: ask x@y.example"},
		"\":fail:\"@example.com\nc@d.example\n":           {"\":fail:\"@example.com", "c@d.example"},
		"a@b.example\x00c@d.example\n":                    {"a@b.example"},
		// An open quote runs into the next line.
		"\"evil\n@drop.example\"\n": {"evil,@drop.example"},
		"":                          nil,
	} {
		var got []string
		parseIncludedList(content, func(dest string) bool {
			got = append(got, dest)
			return true
		})
		if !slices.Equal(got, want) {
			t.Errorf("%q = %q, want %q", content, got, want)
		}
	}
	if !IsExternalDest("evil,@drop.example", map[string]bool{"drop.example": true}) {
		t.Error("an address split over two lines counts as local")
	}
}
