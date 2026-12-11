package phpshield

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestPreludeListRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shield", "preludes.json")
	entries := []PreludeEntry{
		{Dir: "/home/bob/public_html", Prelude: `/home/bob/public_html/it's\x/wordfence-waf.php`, FileID: "1:2:3", Kind: PreludeKindHtaccess},
		{Dir: "/home/alice/public_html", Prelude: "/home/alice/public_html/wordfence-waf.php", FileID: "1:2:3", Kind: PreludeKindUserINI},
		{Dir: "/home/alice/public_html", Prelude: "/home/alice/public_html/other.php", FileID: "1:2:3", Kind: PreludeKindUserINI},
	}
	if err := WritePreludeList(path, entries); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(data) {
		t.Fatalf("list is not JSON: %q", data)
	}
	// One entry per directory: the last write for a directory wins.
	want := []PreludeEntry{entries[2], entries[0]}
	if got := ReadPreludeList(path, os.Geteuid()); !slices.Equal(got, want) {
		t.Fatalf("read = %+v, want %+v", got, want)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v, %v", info.Mode(), err)
	}
}

func TestPreludeListRefusesUnsafeOwnerAndShape(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shield", "preludes.json")
	if err := WritePreludeList(path, []PreludeEntry{{Dir: "/home/a/public_html", Prelude: "/home/a/public_html/w.php", FileID: "1:2:3", Kind: PreludeKindUserINI}}); err != nil {
		t.Fatal(err)
	}
	if got := ReadPreludeList(path, os.Geteuid()+1); got != nil {
		t.Fatalf("list owned by another user was trusted: %+v", got)
	}
	if err := os.Chmod(path, 0o664); err != nil {
		t.Fatal(err)
	}
	if got := ReadPreludeList(path, os.Geteuid()); got != nil {
		t.Fatalf("group-writable list was trusted: %+v", got)
	}
	for _, bad := range []PreludeEntry{
		{Dir: "relative", Prelude: "/home/a/w.php", FileID: "1:2:3", Kind: PreludeKindUserINI},
		{Dir: "/home/a", Prelude: "/home/a/../b/w.php", FileID: "1:2:3", Kind: PreludeKindUserINI},
		{Dir: "/home/a", Prelude: "/home/a/w\n.php", FileID: "1:2:3", Kind: PreludeKindUserINI},
		{Dir: "/home/a", Prelude: "/home/a/w.php", Kind: "php_ini"},
	} {
		if err := WritePreludeList(path, []PreludeEntry{bad}); err == nil {
			t.Errorf("wrote invalid entry %+v", bad)
		}
	}
	if ReadPreludeList(filepath.Join(t.TempDir(), "missing.php"), os.Geteuid()) != nil {
		t.Fatal("missing list returned entries")
	}
}

func TestUpdatePreludeList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shield", "preludes.json")
	keep := PreludeEntry{Dir: "/home/a/public_html", Prelude: "/home/a/public_html/w.php", FileID: "1:2:3", Kind: PreludeKindUserINI}
	drop := PreludeEntry{Dir: "/home/b/public_html", Prelude: "/home/b/public_html/w.php", FileID: "1:2:3", Kind: PreludeKindHtaccess}
	if err := WritePreludeList(path, []PreludeEntry{keep, drop}); err != nil {
		t.Fatal(err)
	}
	err := UpdatePreludeList(path, os.Geteuid(), func(entries []PreludeEntry) []PreludeEntry {
		return slices.DeleteFunc(entries, func(e PreludeEntry) bool { return e.Dir == drop.Dir })
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := ReadPreludeList(path, os.Geteuid()); !slices.Equal(got, []PreludeEntry{keep}) {
		t.Fatalf("after update = %+v", got)
	}
}

func TestPreludeUpdateRefusesUnreadableList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preludes.json")
	const corrupt = "[{"
	if err := os.WriteFile(path, []byte(corrupt), 0644); err != nil {
		t.Fatal(err)
	}
	err := UpdatePreludeList(path, os.Geteuid(), func(entries []PreludeEntry) []PreludeEntry { return entries })
	got, readErr := os.ReadFile(path)
	if err == nil || readErr != nil || string(got) != corrupt {
		t.Fatalf("incremental update replaced an unreadable list: %q, %v, %v", got, err, readErr)
	}
}
