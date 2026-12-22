package platform

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRefusedSiteRoot(t *testing.T) {
	// The same policy covers declared paths, resolved targets and grants.
	refused := []string{
		"", "relative/site", "/", "//", "/var", "/var/", "/srv", "/home", "/usr", "/opt", "/tmp",
		"/etc", "/etc/x", "/etc/nginx/html", "//etc//x/", "/./etc/x", "/proc/1/root", "/sys/kernel",
		"/dev/shm/site", "/boot/efi/site", "/run/user/1000", "/usr/share", "/usr//share/",
		"/var/www/../../etc/x", "/home/u/../..", "/var/www\x00/site",
	}
	for _, p := range refused {
		if !RefusedSiteRoot(p) {
			t.Errorf("RefusedSiteRoot(%q) = false, want refused", p)
		}
	}
	accepted := []string{
		"/usr/local/x", "/usr/share/nginx/html", "/usr//local/x/", "/etc2/site", "/run2/site",
		"/var/www", "/var/www/html", "/var/www/html/", "/srv/app/public", "/home/u",
		"/home/u/public_html", "/home/u/./public_html",
	}
	for _, p := range accepted {
		if RefusedSiteRoot(p) {
			t.Errorf("RefusedSiteRoot(%q) = true, want accepted", p)
		}
	}
}

func TestInForbiddenSiteTree(t *testing.T) {
	// Intermediate directories carry no minimum depth: only the six trees
	// stop a descent.
	for _, p := range []string{"/etc", "/etc/x", "//etc/", "/proc/self", "/sys", "/dev/x", "/boot", "/run/x/y", "relative", "/var/../etc", "/var/www\x00/site"} {
		if !InForbiddenSiteTree(p) {
			t.Errorf("InForbiddenSiteTree(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"/", "/usr", "/usr/share", "/var", "/srv", "/home", "/etc2", "/runner/x", "/var/www/etc"} {
		if InForbiddenSiteTree(p) {
			t.Errorf("InForbiddenSiteTree(%q) = true, want false", p)
		}
	}
}

func setLoginDefs(t *testing.T, content *string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "login.defs")
	if content != nil {
		if err := os.WriteFile(p, []byte(*content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := loginDefsPath
	loginDefsPath = p
	t.Cleanup(func() { loginDefsPath = old })
}

func ptr(s string) *string { return &s }

func TestFirstRegularUID(t *testing.T) {
	ok := []struct {
		name    string
		content *string
		want    uint32
	}{
		{"absent file", nil, 1000},
		{"absent setting", ptr("# UID_MIN 500\nUID_MAX 60000\nUID_MINIMUM 5\n"), 1000},
		{"empty file", ptr(""), 1000},
		{"legacy 500", ptr("UID_MIN 500\n"), 500},
		{"whitespace and comments", ptr("# defaults\n \tUID_MIN\t\t1500   # site users\n"), 1500},
		{"last setting wins", ptr("UID_MIN 500\nUID_MIN 2000\n"), 2000},
	}
	for _, tc := range ok {
		t.Run(tc.name, func(t *testing.T) {
			setLoginDefs(t, tc.content)
			got, err := FirstRegularUID()
			if err != nil || got != tc.want {
				t.Fatalf("FirstRegularUID() = %d, %v; want %d", got, err, tc.want)
			}
		})
	}
	for _, content := range []string{"UID_MIN\n", "UID_MIN=2000\n", "UID_MIN abc\n", "UID_MIN -1\n", "UID_MIN 0x3e8\n", "UID_MIN 4294967296\n", "UID_MIN 1000 2000\n"} {
		t.Run("malformed "+content, func(t *testing.T) {
			setLoginDefs(t, ptr(content))
			if got, err := FirstRegularUID(); err == nil {
				t.Fatalf("FirstRegularUID() = %d, nil; want an error for %q", got, content)
			}
		})
	}
	t.Run("broken policy link", func(t *testing.T) {
		setLoginDefs(t, nil)
		if err := os.Symlink("missing", loginDefsPath); err != nil {
			t.Fatal(err)
		}
		if got, err := FirstRegularUID(); err == nil {
			t.Fatalf("FirstRegularUID() = %d, nil; want a read error for a dangling link", got)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		old := loginDefsPath
		loginDefsPath = t.TempDir() // a directory fails to read even as root
		t.Cleanup(func() { loginDefsPath = old })
		if got, err := FirstRegularUID(); err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("FirstRegularUID() = %d, %v; want a read error, never the default", got, err)
		}
	})
}

const sitePasswd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
svc:x:999:999::/var/lib/svc:/usr/sbin/nologin
alice:x:1000:1000::/home/alice:/bin/bash
site:x:1001:1001::/srv/site:/usr/sbin/nologin
twin1:x:1002:1002::/home/twin1:/bin/bash
twin2:x:1002:1002::/home/twin2:/bin/bash
bad name:x:1003:1003::/home/bad:/bin/bash
nginx:x:1500:1500::/var/lib/nginx:/sbin/nologin
apache:x:2000:2000::/usr/share/httpd:/sbin/nologin
nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin

`

func setPasswd(t *testing.T, content *string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "passwd")
	if content != nil {
		if err := os.WriteFile(p, []byte(*content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := passwdPath
	passwdPath = p
	t.Cleanup(func() { passwdPath = old })
}

func lookupSiteOwner(uid uint32) (string, bool, error) {
	accounts, err := SiteAccounts()
	name, ok := SiteOwner(accounts, uid)
	return name, ok, err
}

func TestSiteOwner(t *testing.T) {
	setLoginDefs(t, nil)
	setPasswd(t, ptr(sitePasswd))
	cases := []struct {
		name string
		uid  uint32
		want string
	}{
		{"first regular uid", 1000, "alice"},
		{"nologin owner stays eligible", 1001, "site"},
		{"below uid min", 999, ""},
		{"root", 0, ""},
		{"low service user", 33, ""},
		{"ambiguous uid", 1002, ""},
		{"missing user", 4242, ""},
		{"invalid name", 1003, ""},
		{"high service uid nginx", 1500, ""},
		{"high service uid apache", 2000, ""},
		{"nobody", 65534, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name, ok, err := lookupSiteOwner(tc.uid)
			if err != nil || name != tc.want || ok != (tc.want != "") {
				t.Fatalf("SiteOwner(%d) = %q, %v, %v; want %q", tc.uid, name, ok, err, tc.want)
			}
		})
	}
}

func TestSiteOwnerUIDPolicy(t *testing.T) {
	setPasswd(t, ptr(sitePasswd))
	setLoginDefs(t, ptr("UID_MIN 500\n"))
	if name, ok, err := lookupSiteOwner(999); err != nil || !ok || name != "svc" {
		t.Fatalf("SiteOwner(999) under UID_MIN 500 = %q, %v, %v; want svc", name, ok, err)
	}
	setLoginDefs(t, ptr("UID_MIN 0\n"))
	if _, ok, err := lookupSiteOwner(0); err != nil || ok {
		t.Fatalf("SiteOwner(0) under UID_MIN 0 = %v, %v; root is never an owner", ok, err)
	}
	setLoginDefs(t, ptr("UID_MIN many\n"))
	if _, ok, err := lookupSiteOwner(1000); err == nil || ok {
		t.Fatalf("SiteOwner with a malformed UID policy = %v, %v; want a gap", ok, err)
	}
}

// The kernel shows files of unmapped owners with this UID, whatever account
// carries it.
func TestSiteOwnerNeverTheOverflowUID(t *testing.T) {
	setLoginDefs(t, nil)
	setPasswd(t, ptr("nfsuser:x:65534:65534::/srv/nfs:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"))
	if name, ok, err := lookupSiteOwner(65534); err != nil || ok {
		t.Fatalf("SiteOwner(65534) = %q, %v, %v; want no owner", name, ok, err)
	}
	if name, ok, err := lookupSiteOwner(1000); err != nil || !ok {
		t.Fatalf("SiteOwner(1000) = %q, %v, %v; want alice", name, ok, err)
	}
}

func TestSiteOwnerLocalIdentity(t *testing.T) {
	setLoginDefs(t, nil)
	const alice = "alice:x:1000:1000::/home/alice:/bin/bash\n"
	const other = "alice:x:2000:2000::/srv/other:/bin/bash\n"
	for _, tc := range []struct {
		name, records, want string
	}{
		{"duplicate name before", other + alice, ""},
		{"duplicate name after", alice + other, ""},
		{"reserved name", "root:x:1000:1000::/srv/site:/bin/bash\n", ""},
		{"comments and blank lines", "# local accounts\n \t\n" + alice, "alice"},
		{"compat entries", alice + "+::::::\n-user::::::\n", "alice"},
		{"compat exclusion", "-alice:x:1000:1000::/home/alice:/bin/bash\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setPasswd(t, ptr(tc.records))
			name, ok, err := lookupSiteOwner(1000)
			if err != nil || name != tc.want || ok != (tc.want != "") {
				t.Fatalf("SiteOwner(1000) = %q, %v, %v; want %q", name, ok, err, tc.want)
			}
		})
	}
}

func TestValidAccountName(t *testing.T) {
	for _, name := range []string{"", ".", "..", "...", "a/b", "a b", "a\x00b", "a\nb"} {
		if ValidAccountName(name) {
			t.Errorf("accepted invalid account %q", name)
		}
	}
	for _, name := range []string{"a", "A_1-2.test", ".hidden", "a..b"} {
		if !ValidAccountName(name) {
			t.Errorf("rejected account %q", name)
		}
	}
}

func TestSiteOwnerFailedLookup(t *testing.T) {
	setLoginDefs(t, nil)
	t.Run("missing account records", func(t *testing.T) {
		setPasswd(t, nil)
		if _, ok, err := lookupSiteOwner(1000); err == nil || ok {
			t.Fatalf("SiteOwner without passwd = %v, %v; want a lookup failure", ok, err)
		}
	})
	t.Run("unreadable account records", func(t *testing.T) {
		old := passwdPath
		passwdPath = t.TempDir()
		t.Cleanup(func() { passwdPath = old })
		if _, ok, err := lookupSiteOwner(1000); err == nil || ok {
			t.Fatalf("SiteOwner with unreadable passwd = %v, %v; want a lookup failure", ok, err)
		}
	})
	for _, line := range []string{"alice:x:1000\n", "alice:x:ten:1000::/home/alice:/bin/bash\n", "alice:x:1000:bad::/home/alice:/bin/bash\n"} {
		t.Run("malformed record", func(t *testing.T) {
			setPasswd(t, ptr(line))
			if _, ok, err := lookupSiteOwner(1000); err == nil || ok {
				t.Fatalf("SiteOwner with record %q = %v, %v; want a lookup failure", line, ok, err)
			}
		})
	}
}

func TestSiteAccounts(t *testing.T) {
	setLoginDefs(t, nil)
	setPasswd(t, ptr(sitePasswd))
	got, err := SiteAccounts()
	want := []SiteAccount{{Name: "alice", UID: 1000, Home: "/home/alice"}, {Name: "site", UID: 1001, Home: "/srv/site"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("SiteAccounts() = %+v, %v; want %+v", got, err, want)
	}
	// Every listed account is the one SiteOwner returns for its UID.
	for _, a := range got {
		if name, ok, err := lookupSiteOwner(a.UID); err != nil || !ok || name != a.Name {
			t.Errorf("SiteOwner(%d) = %q, %v, %v; want %q", a.UID, name, ok, err, a.Name)
		}
	}

	setLoginDefs(t, ptr("UID_MIN many\n"))
	if got, err := SiteAccounts(); err == nil || got != nil {
		t.Fatalf("SiteAccounts with a malformed UID policy = %+v, %v; want a gap", got, err)
	}
	setLoginDefs(t, nil)
	setPasswd(t, nil)
	if got, err := SiteAccounts(); err == nil || got != nil {
		t.Fatalf("SiteAccounts without passwd = %+v, %v; want a lookup failure", got, err)
	}
	setPasswd(t, ptr("alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001\n"))
	if got, err := SiteAccounts(); err == nil || got != nil {
		t.Fatalf("SiteAccounts with a malformed record = %+v, %v; want a lookup failure", got, err)
	}
}
