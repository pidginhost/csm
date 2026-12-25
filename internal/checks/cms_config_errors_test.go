package checks

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCMSConfigLinkedFolderErrors(t *testing.T) {
	root := writeConfigTree(t, map[string]string{"release/config.php": "<?php"})
	link := filepath.Join(root, "current")
	if err := os.Symlink("release", link); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(link, "config.php")
	for _, op := range []string{"open", "openat", "stat", "read"} {
		t.Run(op, func(t *testing.T) {
			withMockOS(t, &mockOS{open: func(name string) (*os.File, error) {
				if name == filepath.Join(root, "release") {
					return os.Open(name)
				}
				return nil, &os.PathError{Op: op, Path: name, Err: syscall.EAGAIN}
			}})
			_, err := parseOpenCartConfig(t.Context(), path)
			var pe *os.PathError
			if !errors.Is(err, syscall.EAGAIN) || !errors.As(err, &pe) || pe.Path != path {
				t.Fatalf("expected EAGAIN for %s, got %v", path, err)
			}
			if op == "openat" || op == "open" {
				if tenantLeasePath(err) != path || tenantReadFailed(err) {
					t.Errorf("lease did not cover the original path: %v", err)
				}
			} else if !tenantReadFailed(err) || pe.Op != op {
				t.Errorf("%s failure reported as a lease: %v", op, err)
			}
		})
	}
}

func TestCMSConfigUnresolvedFolder(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("loop", filepath.Join(root, "loop")); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]error{"missing": os.ErrNotExist, "loop": syscall.ELOOP} {
		dir, err := cmsConfigFolder(filepath.Join(root, name, "config.php"))
		if dir != "" || !errors.Is(err, want) || tenantReadFailed(err) {
			t.Errorf("%s: expected a site-local resolution failure, got %q, %v", name, dir, err)
		}
	}
}
