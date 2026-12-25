package mysqlclient

import (
	"context"
	"net"
	"os"
	"path/filepath"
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
