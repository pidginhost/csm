package mysqlclient

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestExplicitSocketInSharedDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if err = os.Chmod(dir, 0o777); err != nil { // #nosec G302 -- simulate a shared directory without the sticky bit.
		t.Fatal(err)
	}
	cnf := filepath.Join(t.TempDir(), "my.cnf")
	writeRootCnf(t, cnf, "[client]\nsocket="+path+"\n")
	SetRootCnfPath(cnf)
	t.Cleanup(func() { SetRootCnfPath("/root/.my.cnf") })
	root, err := loadRootCreds()
	if err != nil {
		t.Fatal(err)
	}
	site := Creds{Host: path, User: "site", DBName: "site"}
	for _, tc := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"site", func(ctx context.Context) error { _, err := PerAccountQuery(ctx, site, "SELECT 1"); return err }},
		{"admin server", func(ctx context.Context) error { _, err := AdminServerQuery(ctx, site, "SELECT 1"); return err }},
		{"root schema", func(ctx context.Context) error { _, err := PerAccountQuery(ctx, root, "SELECT 1"); return err }},
		{"root pool", func(ctx context.Context) error { _, err := RootQuery(ctx, "SELECT 1"); return err }},
		{"root exec", func(ctx context.Context) error {
			_, err := (RootSchema{Name: "site"}).Exec(ctx, "SELECT 1")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := tc.run(ctx); err == nil || !strings.Contains(err.Error(), "untrusted database socket") {
				t.Errorf("expected refusal before handshake, got %v", err)
			}
		})
	}
}

func TestSocketDirectoryComponents(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)
	for _, dir := range []string{"run/mysqld", "var", "shared/sub", "group/sub", "tmp/private"} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for dir, mode := range map[string]os.FileMode{"shared": 0o777, "group": 0o770, "tmp": os.ModeSticky | 0o777} {
		if err := os.Chmod(dir, mode); err != nil { // #nosec G302 -- shared directories under test.
			t.Fatal(err)
		}
	}
	for _, name := range []string{"run/mysqld/s", "shared/s", "shared/sub/s", "group/sub/s", "tmp/private/s"} {
		listener, err := net.Listen("unix", name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
	}
	for link, target := range map[string]string{
		"var/run":        "../run",
		"var/db":         "../run/mysqld",
		"mysql.sock":     "var/db/../mysqld/s",
		"tmp/mysql.sock": "../var/run/mysqld/s",
		"tmp/db":         "../run/mysqld",
		"shared/db":      "../run/mysqld",
		"group/db":       filepath.Join(base, "run/mysqld"),
		"via":            "shared/db/s",
		"sub":            "shared/sub",
		"relative":       "sub/../s",
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	// Run as root to exercise trusted entries, or as an ordinary user
	// to exercise the ownership refusals.
	foreign := os.Geteuid() != 0
	for _, tc := range []struct {
		path           string
		shared, unsafe bool
	}{
		{"var/run/mysqld/s", false, false},
		{"mysql.sock", false, false},
		{"tmp/private/s", false, false},
		{"tmp/mysql.sock", true, foreign},
		{"tmp/db/s", true, foreign},
		{"shared/sub/s", true, true},
		{"shared/db/s", true, true},
		{"via", true, true},
		{"sub/../s", true, true},
		{"relative", true, true},
		{"group/db/s", true, foreign},
		{"group/sub/s", true, foreign},
	} {
		if _, err := os.Stat(tc.path); err != nil {
			t.Fatal(err)
		}
		if shared, unsafe := socketDirectory(tc.path); shared != tc.shared || unsafe != tc.unsafe {
			t.Errorf("%s: shared=%v unsafe=%v, want %v %v", tc.path, shared, unsafe, tc.shared, tc.unsafe)
		}
		conn, err := Creds{admin: true}.dial(t.Context(), "unix", tc.path)
		if err == nil {
			_ = conn.Close()
		}
		if tc.unsafe && !errors.Is(err, errUntrustedSocket) || !tc.unsafe && err != nil {
			t.Errorf("%s: dial error %v, want unsafe=%v", tc.path, err, tc.unsafe)
		}
	}
}

func TestSocketLinkLimit(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("0", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 40; i++ {
		if err := os.Symlink(strconv.Itoa(i-1), strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(".", "dir"); err != nil {
		t.Fatal(err)
	}
	if plantedSocket("40") || plantedSocket("dir/39") || !plantedSocket("dir/40") {
		t.Error("socket lookup must allow exactly 40 links across the entire path")
	}
}

func TestDatabaseSocketRejectsGroupWritableDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mysql.sock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(path, 12345, 12345); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o770); err != nil { // #nosec G302 -- another group member can replace the socket.
		t.Fatal(err)
	}
	if !plantedSocket(path) {
		t.Error("trusted a replaceable socket")
	}
}

// Links lead from a safe directory into a shared one, directly or on the way.
func TestSocketLinkThroughSharedDirectory(t *testing.T) {
	shared, safe := t.TempDir(), t.TempDir()
	if err := os.Chmod(shared, 0o777); err != nil { // #nosec G302 -- simulate a directory anyone can write to.
		t.Fatal(err)
	}
	if err := os.Chmod(safe, 0o755); err != nil { // #nosec G302 -- the usual mode of a socket directory.
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(shared, "s"), filepath.Join(safe, "s")} {
		listener, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
	}
	for link, target := range map[string]string{
		filepath.Join(safe, "direct"):  filepath.Join(shared, "s"),
		filepath.Join(shared, "hop"):   filepath.Join(safe, "s"),
		filepath.Join(safe, "through"): filepath.Join(shared, "hop"),
		filepath.Join(safe, "inside"):  "s",
		filepath.Join(safe, "loop"):    "loop",
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	for name, trusted := range map[string]bool{"s": true, "inside": true, "direct": false, "through": false, "loop": false} {
		path := filepath.Join(safe, name)
		conn, err := Creds{User: "root", admin: true}.dial(t.Context(), "unix", path)
		if err == nil {
			_ = conn.Close()
		}
		if (err == nil) != trusted || plantedSocket(path) == trusted {
			t.Errorf("%s: dial error %v, planted=%v, want trusted=%v", name, err, plantedSocket(path), trusted)
		}
	}
}
