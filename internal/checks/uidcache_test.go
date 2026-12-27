package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLookupUserHitAndCache(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "passwd")
	if err := os.WriteFile(path, []byte("alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cache := newUIDCache(path)
	if got := cache.Lookup(1000); got != "alice" {
		t.Fatalf("uid 1000 = %q, want alice", got)
	}
	if got := cache.Lookup(1001); got != "bob" {
		t.Fatalf("uid 1001 = %q, want bob", got)
	}
	// While the file is unchanged, or gone for a moment, names come from memory.
	cache.m[1000] = "from memory"
	if got := cache.Lookup(1000); got != "from memory" {
		t.Fatalf("unchanged file: uid 1000 = %q, want the cached name", got)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if got := cache.Lookup(1000); got != "from memory" {
		t.Fatalf("missing file: uid 1000 = %q, want the last known name", got)
	}
}

// A removed account's UID goes to the next account created. Findings must
// name the account that has the UID now.
func TestLookupUserFollowsAReusedUID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd")
	replace := func(text string) {
		t.Helper()
		if err := os.WriteFile(path+"+", []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+"+", path); err != nil {
			t.Fatal(err)
		}
	}
	replace("alice:x:1001:1001::/home/alice:/bin/bash\n")
	cache := newUIDCache(path)
	if got := cache.Lookup(1001); got != "alice" {
		t.Fatalf("uid 1001 = %q, want alice", got)
	}
	replace("")
	if got := cache.Lookup(1001); got != "uid:1001" {
		t.Fatalf("removed account: uid 1001 = %q, want uid:1001", got)
	}
	replace("carol:x:1001:1001::/home/carol:/bin/bash\n")
	if got := cache.Lookup(1001); got != "carol" {
		t.Fatalf("reused uid 1001 = %q, want carol", got)
	}
	if got := cache.HomeDir("carol"); got != "/home/carol" {
		t.Fatalf("home of carol = %q, want /home/carol", got)
	}

	t.Cleanup(swapDefaultUIDCacheForTest(path))
	for _, name := range []string{"carol", "alice"} {
		replace(name + ":x:1001:1001::/home/" + name + ":/bin/bash\n")
		f, ok := EvaluateSensitiveFileWrite("/etc/shadow", 1001, 42, "vi")
		if !ok || !strings.Contains(f.Details, "User: "+name) {
			t.Fatalf("finding details = %q, want User: %s", f.Details, name)
		}
	}
}

func TestLookupUserMissReturnsUIDString(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "passwd")
	if err := os.WriteFile(path, []byte("alice:x:1000:1000::/home/alice:/bin/bash\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cache := newUIDCache(path)
	if got := cache.Lookup(9999); got != "uid:9999" {
		t.Fatalf("missing uid = %q, want uid:9999", got)
	}
}

func TestLookupUserMalformedLineSkipped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "passwd")
	if err := os.WriteFile(path, []byte("garbage line no colons\nalice:x:1000:1000::/h:/sh\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cache := newUIDCache(path)
	if got := cache.Lookup(1000); got != "alice" {
		t.Fatalf("uid 1000 = %q, want alice", got)
	}
}

func TestLookupUserRefreshRereads(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "passwd")
	if err := os.WriteFile(path, []byte("alice:x:1000:1000::/home/alice:/bin/bash\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cache := newUIDCache(path)
	cache.Lookup(1000) // prime
	// Replace alice with carol at the same uid.
	if err := os.WriteFile(path, []byte("carol:x:1000:1000::/home/carol:/bin/bash\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cache.Refresh()
	if got := cache.Lookup(1000); got != "carol" {
		t.Fatalf("after Refresh, uid 1000 = %q, want carol", got)
	}
}

// An extra FTP login can share the hosting account's UID. The account
// lookup and wpCommandAccounts must agree on the primary login.
func TestLookupUserSharedUID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd")
	data := "alice:x:1001:1001::/home/alice:/bin/sh\nftp:x:1001:1001::/home/alice/files:/bin/false\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := newUIDCache(path)
	if got := cache.Lookup(1001); got != "alice" {
		t.Errorf("shared uid = %q, want alice", got)
	}
	if got := cache.HomeDir("ftp"); got != "/home/alice/files" {
		t.Errorf("extra login home = %q", got)
	}
}
