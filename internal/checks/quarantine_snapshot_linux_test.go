package checks

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestQuarantineDirectoryPublishesFinalSnapshot(t *testing.T) {
	dir, qdir := treeMounts(t)
	assets := filepath.Join(dir, "assets")
	const attr = "user.csm-test"
	if err := unix.Setxattr(assets, attr, []byte("first"), 0); err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(1600000000, 0)
	onTreeHook(t, &quarantineTreeCopied, func(string) {
		if entries, err := os.ReadDir(qdir); err != nil {
			t.Fatal(err)
		} else {
			for _, e := range entries {
				if filepath.Ext(e.Name()) == ".meta" {
					t.Error("restore record published before capture")
				}
			}
		}
		if err := errors.Join(os.Remove(filepath.Join(assets, "style.css")), os.Remove(filepath.Join(assets, "empty")), unix.Removexattr(assets, attr), os.Chmod(dir, 0710), os.Chtimes(dir, stamp, stamp)); err != nil {
			t.Fatal(err)
		}
	})
	if res := fixTree(t, dir); !res.Success {
		t.Fatalf("fix = %+v", res)
	}
	item := onlyQuarantined(t, dir, qdir)
	if entries, err := os.ReadDir(filepath.Join(item, "assets")); err != nil || len(entries) != 0 {
		t.Errorf("stale entries %v, %v", entries, err)
	}
	if _, err := unix.Getxattr(filepath.Join(item, "assets"), attr, nil); !errors.Is(err, unix.ENODATA) {
		t.Errorf("deleted attribute survived: %v", err)
	}
	var meta QuarantineMeta
	data, err := os.ReadFile(item + ".meta")
	if err != nil || json.Unmarshal(data, &meta) != nil || meta.Mode != "drwx--x---" || !meta.OriginalModTime.Equal(stamp) {
		t.Errorf("restore mode %q, time %v, err %v", meta.Mode, meta.OriginalModTime, err)
	}
}

func TestQuarantineDirectoryCollisionRetainsOlderEvidence(t *testing.T) {
	for _, part := range []string{"content", "record"} {
		t.Run(part, func(t *testing.T) {
			dir, qdir := treeMounts(t)
			item := filepath.Join(qdir, "saved")
			older := item + ".meta"
			if part == "content" {
				if err := os.Mkdir(item, 0700); err != nil {
					t.Fatal(err)
				}
				older = filepath.Join(item, "page")
			}
			if err := os.WriteFile(older, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err = quarantineTarget(dir, item, info, quarantineMetadata(dir, info, "test")); !errors.Is(err, os.ErrExist) {
				t.Fatalf("collision: %v", err)
			}
			if data, err := os.ReadFile(older); err != nil || string(data) != "original" {
				t.Errorf("lost previous %s: %v", part, err)
			}
			if _, err := os.Stat(filepath.Join(dir, "index.php")); err != nil {
				t.Errorf("source: %v", err)
			}
			if entries, err := os.ReadDir(qdir); err != nil || len(entries) != 1 {
				t.Errorf("quarantine: %v, %v", entries, err)
			}
		})
	}
}

func TestQuarantineDirectoryRecreatedDuringCopy(t *testing.T) {
	dir, qdir := treeMounts(t)
	onTreeHook(t, &quarantineTreeCaptured, func(string) {
		if err := os.WriteFile(dir, []byte("replacement"), 0600); err != nil {
			t.Fatal(err)
		}
	})
	res := fixTree(t, dir)
	if res.Success || res.Action == "" || res.Error == "" {
		t.Errorf("fix must keep the finding open: %+v", res)
	}
	if data, err := os.ReadFile(dir); err != nil || string(data) != "replacement" {
		t.Errorf("replacement: %v", err)
	}
	if matches, err := filepath.Glob(filepath.Join(qdir, "*", "index.php")); err != nil || len(matches) != 1 {
		t.Errorf("quarantined page: %v, %v", matches, err)
	}
}
