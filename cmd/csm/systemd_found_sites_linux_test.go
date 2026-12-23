package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The check of a real site, with its real identity. It needs directories of
// root and of a tenant, so it runs as root: in CI, in the job "test".
func TestFoundSiteAncestorOnRealDirectories(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv("CI_JOB_NAME") == "test" {
			t.Fatal("the CI job test must run as root")
		}
		t.Skip("needs root to create directories of other owners")
	}
	const tenant = 1001
	for _, tc := range []struct {
		name string
		mode os.FileMode // of the parent of the site
		uid  int         // of that parent
		// change runs after discovery saw the site.
		change func(t *testing.T, parent, site string)
		// "parent", "above" or "" for a refused site
		want string
	}{
		{name: "good", mode: 0o755, want: "parent"},
		{name: "group-writable parent", mode: 0o775, want: "above"},
		{name: "parent writable by others", mode: 0o757, want: "above"},
		{name: "sticky parent", mode: 0o777 | os.ModeSticky, want: "above"},
		{name: "parent of the tenant", mode: 0o755, uid: tenant, want: "above"},
		{name: "link in the path", mode: 0o755, change: func(t *testing.T, parent, _ string) {
			if err := errors.Join(os.Rename(parent, parent+"-real"), os.Symlink(parent+"-real", parent)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "another directory", mode: 0o755, change: func(t *testing.T, _, site string) {
			if err := errors.Join(os.Rename(site, site+"-old"), os.Mkdir(site, 0o755), os.Chown(site, tenant, tenant)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "another owner", mode: 0o755, change: func(t *testing.T, _, site string) {
			if err := os.Chown(site, tenant+1, tenant); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			above, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			parent := filepath.Join(above, "sites")
			path := filepath.Join(parent, "shop")
			err = errors.Join(os.Chmod(above, 0o755), os.MkdirAll(path, 0o755), os.Chown(path, tenant, tenant),
				os.Chown(parent, tc.uid, 0), os.Chmod(parent, tc.mode))
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			st := info.Sys().(*syscall.Stat_t)
			site := webSite(path)
			site.Dev, site.Ino, site.UID = uint64(st.Dev), st.Ino, st.Uid
			if tc.change != nil {
				tc.change(t, parent, path)
			}
			want := map[string]string{"parent": parent, "above": above}[tc.want]
			grant, err := foundSiteAncestor(site)
			if grant != want || errors.Is(err, errFoundSiteChanged) != (want == "") || want != "" && err != nil {
				t.Errorf("grant %q, %v, want %q", grant, err, want)
			}
		})
	}
	// The site itself is a link of root to a directory of root.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("/usr/share", link); err != nil {
		t.Fatal(err)
	}
	if grant, err := rootControlledAncestor(link); err == nil {
		t.Errorf("link: grant %q", grant)
	}
}
