package phpshield

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestExemptHomesResolvesSortsAndReportsUnknown(t *testing.T) {
	homes := map[string]string{"bob": "/home2/bob", "alice": "/home/alice"}
	resolve := func(name string) (string, error) {
		if home, ok := homes[name]; ok {
			return home, nil
		}
		return "", errors.New("no such account")
	}
	got, unresolved := ExemptHomes([]string{"bob", "ghost", "alice", "bob"}, resolve)
	if want := []string{"/home/alice", "/home2/bob"}; !slices.Equal(got, want) {
		t.Fatalf("homes = %v, want %v", got, want)
	}
	if want := []string{"ghost"}; !slices.Equal(unresolved, want) {
		t.Fatalf("unresolved = %v, want %v", unresolved, want)
	}
}

// A home of "/" or a relative path would exempt every script on the host.
func TestExemptHomesRefusesHomesThatCoverOtherAccounts(t *testing.T) {
	for _, home := range []string{"/", "", "home/alice", "/home/../alice", "/home"} {
		got, unresolved := ExemptHomes([]string{"alice"}, func(string) (string, error) { return home, nil })
		if len(got) != 0 || !slices.Equal(unresolved, []string{"alice"}) {
			t.Errorf("home %q: homes=%v unresolved=%v, want refused", home, got, unresolved)
		}
	}
}

func TestExemptScriptMatchesWholeHomeOnly(t *testing.T) {
	homes := []string{"/home/alice"}
	for script, want := range map[string]bool{
		"/home/alice/public_html/index.php":    true,
		"/home/alice2/public_html/index.php":   false,
		"/home/alice":                          false,
		"/home/alice/../bob/public_html/x.php": false,
		"/home/bob/public_html/index.php":      false,
		"":                                     false,
	} {
		if got := ExemptScript(homes, script); got != want {
			t.Errorf("ExemptScript(%q) = %v, want %v", script, got, want)
		}
	}
}

func TestWriteExemptListReplacesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shield", "exempt")
	if err := WriteExemptList(path, []string{"/home/alice", "/home2/bob"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteExemptList(path, []string{"/home/alice"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "/home/alice\n" {
		t.Fatalf("list = %q", data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v, want 0644 so every PHP pool can read it", info.Mode().Perm())
	}
}

func TestWriteExemptListEmptyLeavesEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exempt")
	if err := WriteExemptList(path, nil); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || len(data) != 0 {
		t.Fatalf("list = %q, %v; want empty file", data, err)
	}
}

func TestReadExemptListSkipsEntriesThatCoverOtherAccounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exempt")
	if got := ReadExemptList(path); got != nil {
		t.Fatalf("missing list = %v, want nobody exempt", got)
	}
	if err := os.WriteFile(path, []byte("/home/alice\n/\n/home\nrelative/x\n\n/home2/bob\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, want := ReadExemptList(path), []string{"/home/alice", "/home2/bob"}; !slices.Equal(got, want) {
		t.Fatalf("homes = %v, want %v", got, want)
	}
}
