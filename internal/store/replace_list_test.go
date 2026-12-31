package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// treeText maps every file below dir to its content.
func treeText(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || !info.Mode().IsRegular() {
			return err
		}
		data, readErr := os.ReadFile(path)
		rel, _ := filepath.Rel(dir, path)
		out[rel] = string(data)
		return readErr
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func putTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(body), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
}

var errStopped = errors.New("stopped here")

// stopAfter runs fn and stops it at the nth step. It reports whether fn got
// that far.
func stopAfter(t *testing.T, n int, fn func() error) (stopped bool) {
	t.Helper()
	replaceListStep = func() {
		if n--; n == 0 {
			panic(errStopped)
		}
	}
	defer func() {
		replaceListStep = nil
		if p := recover(); p != nil {
			if p != errStopped {
				panic(p)
			}
			stopped = true
		}
	}()
	if err := fn(); err != nil {
		t.Fatal(err)
	}
	return false
}

func TestReplaceListFinishesFromEveryStep(t *testing.T) {
	want := map[string]string{
		"state/csm.db": "new", "state/firewall/state.json": "new", "state/dir/a": "new",
		"keys/k": "new", "keys.old/k": "old", "state/other": "same",
	}
	for n := 1; ; n++ {
		base := t.TempDir()
		state := filepath.Join(base, "state")
		putTree(t, base, map[string]string{
			"state/csm.db": "old", "state/new-db": "new",
			"state/firewall/new-rows": "new", "state/firewall/window": "old",
			"state/dir/a": "old", "state/dir/b": "old", "state/new-dir/a": "new",
			"keys/k": "old", "new-keys/k": "new", "state/gone/x": "old", "state/other": "same",
		})
		steps := []ReplaceStep{
			{To: filepath.Join(state, "csm.db"), From: "new-db"},
			{To: filepath.Join(state, "firewall", "state.json"), From: "new-rows"},
			{To: filepath.Join(state, "firewall", "window")},
			{To: filepath.Join(state, "dir"), From: "new-dir"},
			{To: filepath.Join(base, "keys"), From: "new-keys", Keep: "keys.old"},
			{To: filepath.Join(state, "gone")},
		}
		stopped := stopAfter(t, n, func() error {
			if err := SaveReplaceList(state, steps); err != nil {
				return err
			}
			return FinishReplaceList(state)
		})
		// The second run may be stopped as well.
		stopAfter(t, n, func() error { return FinishReplaceList(state) })
		if err := FinishReplaceList(state); err != nil {
			t.Fatalf("stopped at step %d: %v", n, err)
		}
		if got := treeText(t, base); !reflect.DeepEqual(got, want) {
			t.Fatalf("stopped at step %d: %v", n, got)
		}
		if !stopped {
			if n < 10 {
				t.Fatalf("only %d steps were tried", n)
			}
			return
		}
	}
}

func TestReplaceListRefusesOtherPaths(t *testing.T) {
	base := t.TempDir()
	state := filepath.Join(base, "csm", "state")
	putTree(t, base, map[string]string{"outside": "same", "csm/state/new": "new", "csm/state/csm.db": "old"})
	if err := os.Symlink(base, filepath.Join(state, "link")); err != nil {
		t.Fatal(err)
	}
	before := treeText(t, filepath.Join(base, "csm", "state"))
	good := ReplaceStep{To: filepath.Join(state, "csm.db"), From: "new"}
	for name, bad := range map[string]ReplaceStep{
		"outside":          {To: filepath.Join(base, "outside")},
		"above":            {To: filepath.Join(base, "csm")},
		"dots":             {To: state + "/../../outside"},
		"relative":         {To: "csm.db"},
		"the state":        {To: state},
		"the list":         {To: filepath.Join(state, replaceListName)},
		"through a link":   {To: filepath.Join(state, "link", "outside")},
		"source elsewhere": {To: filepath.Join(state, "csm.db"), From: "../../outside"},
		"kept elsewhere":   {To: filepath.Join(state, "csm.db"), From: "new", Keep: "../kept"},
	} {
		if err := SaveReplaceList(state, []ReplaceStep{good, bad}); err == nil {
			t.Errorf("%s: saved", name)
		}
		data, err := json.Marshal(replaceList{Steps: []ReplaceStep{good, bad}})
		if err != nil {
			t.Fatal(err)
		}
		list := filepath.Join(state, replaceListName)
		if err = os.WriteFile(list, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err = FinishReplaceList(state); err == nil {
			t.Errorf("%s: finished", name)
		}
		if err = os.Remove(list); err != nil {
			t.Fatalf("%s: the refused list is gone: %v", name, err)
		}
		if got := treeText(t, state); !reflect.DeepEqual(got, before) {
			t.Fatalf("%s: %v", name, got)
		}
	}
	if data, err := os.ReadFile(filepath.Join(base, "outside")); err != nil || string(data) != "same" {
		t.Fatalf("outside = %q, %v", data, err)
	}
}

func TestReplaceListUnreadable(t *testing.T) {
	state := t.TempDir()
	if err := FinishReplaceList(state); err != nil {
		t.Fatalf("without a list: %v", err)
	}
	putTree(t, state, map[string]string{replaceListName: "{broken"})
	if err := FinishReplaceList(state); err == nil || !strings.Contains(err.Error(), replaceListName) {
		t.Fatalf("broken list: %v", err)
	}
}

// A restore that stopped before its list was saved changed nothing, but its
// prepared copies take as much space as the databases.
func TestReplaceListRemovesUnlistedCopies(t *testing.T) {
	state := t.TempDir()
	keep := map[string]string{"csm.db": "same", ".csm-restore-old-7": "same", "firewall/state.json": "same"}
	putTree(t, state, keep)
	putTree(t, state, map[string]string{".csm-restore-new-1": "x", ".csm-restore-new-2/a": "x", "firewall/.csm-restore-new-3": "x"})
	if err := FinishReplaceList(state); err != nil {
		t.Fatal(err)
	}
	if got := treeText(t, state); !reflect.DeepEqual(got, keep) {
		t.Fatalf("left %v", got)
	}
}
