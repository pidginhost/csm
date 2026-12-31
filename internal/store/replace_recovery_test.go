package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/firewall"
)

func TestReplaceListSurvivesAChangeOfStateAlias(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	alias := filepath.Join(t.TempDir(), "alias")
	putTree(t, state, map[string]string{"old": "old", "new": "new", "firewall/new": "rows"})
	if err := os.Symlink(state, alias); err != nil {
		t.Fatal(err)
	}
	if err := SaveReplaceList(alias, []ReplaceStep{
		{To: filepath.Join(alias, "old"), From: "new"},
		{To: filepath.Join(alias, "firewall", "state.json"), From: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := FinishReplaceList(state); err != nil {
		t.Fatal(err)
	}
	if got := treeText(t, state); !reflect.DeepEqual(got, map[string]string{"old": "new", "firewall/state.json": "rows"}) {
		t.Fatalf("replayed files = %v", got)
	}
}

func TestReplaceListHandlesAChangeToADirectory(t *testing.T) {
	state := t.TempDir()
	putTree(t, state, map[string]string{"firewall": "old", "new/state.json": "new"})
	if err := SaveReplaceList(state, []ReplaceStep{{To: filepath.Join(state, "firewall"), From: "new"}}); err != nil {
		t.Fatal(err)
	}
	if err := FinishReplaceList(state); err != nil {
		t.Fatal(err)
	}
	if got := treeText(t, state); !reflect.DeepEqual(got, map[string]string{"firewall/state.json": "new"}) {
		t.Fatalf("replayed files = %v", got)
	}
}

func TestReplaceListRefusesMissingFilesAndInvalidPlans(t *testing.T) {
	for _, invalid := range []string{"null", "{}", `{"steps":[{"to":"STATE/csm.lock"}]}`, `{"steps":[{"to":"STATE/file","from":"replace_list.json"}]}`} {
		state := t.TempDir()
		putTree(t, state, map[string]string{replaceListName: strings.ReplaceAll(invalid, "STATE", state), "csm.lock": "held"})
		before := treeText(t, state)
		if err := FinishReplaceList(state); err == nil || !reflect.DeepEqual(before, treeText(t, state)) {
			t.Errorf("accepted or changed an invalid list %s: %v", invalid, err)
		}
	}
	state := t.TempDir()
	putTree(t, state, map[string]string{"new": "new"})
	if err := SaveReplaceList(state, []ReplaceStep{{To: filepath.Join(state, "csm.db"), From: "new"}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(state, "new")); err != nil {
		t.Fatal(err)
	}
	if err := FinishReplaceList(state); err == nil || !ReplaceListSaved(state) {
		t.Fatalf("the new and old files are both missing, replay = %v", err)
	}
}

func TestReplaceListCleanupStaysInTheStateTree(t *testing.T) {
	parent := t.TempDir()
	state := filepath.Join(parent, "state[1]")
	other := filepath.Join(parent, "state1")
	putTree(t, state, map[string]string{".csm-restore-new-4": "remove", ".csm-restore-new-notes": "keep"})
	putTree(t, other, map[string]string{".csm-restore-new-1": "keep"})
	if err := FinishReplaceList(state); err != nil {
		t.Fatal(err)
	}
	if got := treeText(t, state); !reflect.DeepEqual(got, map[string]string{".csm-restore-new-notes": "keep"}) {
		t.Errorf("state after cleanup = %v", got)
	}
	plain := t.TempDir()
	putTree(t, plain, map[string]string{".csm-restore-new-notes": "keep"})
	if err := os.Symlink(other, filepath.Join(plain, "firewall")); err != nil {
		t.Fatal(err)
	}
	if err := FinishReplaceList(plain); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(plain, ".csm-restore-new-notes"), filepath.Join(other, ".csm-restore-new-1")} {
		if b, err := os.ReadFile(path); err != nil || string(b) != "keep" {
			t.Errorf("cleanup changed %s: %q, %v", path, b, err)
		}
	}
}

func TestImportDoesNotDisplaceUnfinishedRestore(t *testing.T) {
	target := settledHost(t, "target")
	putTree(t, target, map[string]string{replaceListName: "{", "unrelated": "original"})
	before := treeText(t, target)
	source := settledHost(t, "source")
	putTree(t, source, map[string]string{"unrelated": "new"})
	err := importHost(exportHost(t, source), target, "all")
	if err == nil || errors.Is(err, os.ErrNotExist) || !reflect.DeepEqual(before, treeText(t, target)) {
		t.Fatalf("import wrote over unfinished work: %v", err)
	}
}

func TestImportKeepsFilesAfterUncertainListSync(t *testing.T) {
	source, target := settledHost(t, "source"), settledHost(t, "target")
	archive := exportHost(t, source)
	writeReplaceList = func(path string, mode os.FileMode, data []byte) error {
		if err := atomicio.AtomicWrite(path, mode, data); err != nil {
			t.Fatal(err)
		}
		return syscall.EIO
	}
	t.Cleanup(func() { writeReplaceList = atomicio.AtomicWrite })
	if err := importHost(archive, target, "all"); !errors.Is(err, syscall.EIO) || !ReplaceListSaved(target) {
		t.Fatalf("uncertain list publication: %v", err)
	}
	if err := FinishReplaceList(target); err != nil {
		t.Fatal(err)
	}
	wantHost(t, target, "source", "source")
}

func TestReplaceListRejectsOverlappingPaths(t *testing.T) {
	state := t.TempDir()
	putTree(t, state, map[string]string{"new": "one", "sub/new": "two", "saved": "old"})
	for _, steps := range [][]ReplaceStep{
		{{To: filepath.Join(state, "saved"), From: "saved"}},
		{{To: filepath.Join(state, "saved"), From: "new", Keep: "new"}},
		{{To: filepath.Join(state, "saved"), From: "new"}, {To: filepath.Join(state, "other"), From: "new"}},
		{{To: filepath.Join(state, "sub"), From: "new"}, {To: filepath.Join(state, "sub", "saved"), From: "new"}},
	} {
		if err := SaveReplaceList(state, steps); err == nil {
			t.Errorf("published a plan that consumes its own inputs: %+v", steps)
		}
		list, err := json.Marshal(replaceList{Steps: steps})
		if err != nil {
			t.Fatal(err)
		}
		putTree(t, state, map[string]string{replaceListName: string(list)})
		before := treeText(t, state)
		if err := FinishReplaceList(state); err == nil || !reflect.DeepEqual(before, treeText(t, state)) {
			t.Fatalf("replayed conflicting steps %+v: %v", steps, err)
		}
	}
}

func TestReplaceListBoundsOpenFiles(t *testing.T) {
	inChild(t, t.Name(), func() {
		state := t.TempDir()
		var steps []ReplaceStep
		want := map[string]string{}
		for i := range 64 {
			name := strconv.Itoa(i)
			putTree(t, state, map[string]string{name + "/new": name})
			want[name+"/file"] = name
			steps = append(steps, ReplaceStep{To: filepath.Join(state, name, "file"), From: "new"})
		}
		var limit syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
			t.Fatal(err)
		}
		limit.Cur = min(limit.Cur, 40)
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
			t.Fatal(err)
		}
		if err := SaveReplaceList(state, steps); err != nil {
			t.Fatal(err)
		}
		if err := FinishReplaceList(state); err != nil {
			t.Fatal(err)
		}
		if got := treeText(t, state); !reflect.DeepEqual(got, want) {
			t.Fatalf("restored %d entries, want %d with their original content", len(got), len(want))
		}
	})
}

func TestImportCannotReplaceASiblingBeforePublishing(t *testing.T) {
	source, rules := settledHost(t, "new"), t.TempDir()
	putTree(t, rules, map[string]string{"policy": "new"})
	archive := exportHost(t, source, func(o *ExportOptions) { o.RulesPath = rules })
	target := settledHost(t, "old")
	dest := filepath.Join(filepath.Dir(target), "rules")
	putTree(t, dest, map[string]string{"policy": "old"})
	normal := writeReplaceList
	writeReplaceList = func(string, os.FileMode, []byte) error { return syscall.ENOSPC }
	t.Cleanup(func() { writeReplaceList = normal })
	_, err := Import(ImportOptions{StatePath: target, RulesPath: dest, SrcPath: archive})
	if !errors.Is(err, syscall.ENOSPC) || !reflect.DeepEqual(treeText(t, dest), map[string]string{"policy": "old"}) {
		t.Errorf("rules after failed publication: %v, %v", treeText(t, dest), err)
	}
	wantHost(t, target, "old", "old")
}

// A host that never saved a row has nothing a restore must keep, however
// complete its database and copy are. Its first row or clock changes that.
func TestFreshFirewallHoldsNoStateToKeep(t *testing.T) {
	for name, save := range map[string]func(*FirewallDB) error{
		"nothing": nil,
		"rows": func(db *FirewallDB) error {
			revision, err := db.FirewallRevision()
			if err != nil {
				return err
			}
			_, err = db.ReplaceFirewallState(revision, firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "192.0.2.1", BlockedAt: time.Now()}}})
			return err
		},
		"clock": func(db *FirewallDB) error {
			return db.SaveLeaseCheckpoint(firewall.LeaseCheckpoint{Lease: time.Now(), BootID: "boot", SinceBoot: 1})
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			db, _, err := OpenFirewall(state, nil)
			if err != nil {
				t.Fatal(err)
			}
			if save != nil {
				err = save(db)
			}
			if err = errors.Join(err, db.Close()); err != nil {
				t.Fatal(err)
			}
			if _, err = os.Stat(filepath.Join(state, "firewall", "state.json")); err != nil {
				t.Fatal(err)
			}
			if got, err := HasFirewallState(state); err != nil || got != (save != nil) {
				t.Fatalf("has state = %v, %v", got, err)
			}
		})
	}
	state := t.TempDir()
	db, _, err := OpenFirewall(state, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(db.Close(), os.WriteFile(filepath.Join(state, "firewall", "state.json"), []byte(`{"blocked":[]}`), 0o600)); err != nil {
		t.Fatal(err)
	}
	if got, err := HasFirewallState(state); err != nil || !got {
		t.Fatalf("a list an older version wrote was ignored: %v, %v", got, err)
	}
}
