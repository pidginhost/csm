package daemon

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// SELinux refuses a confined PHP-FPM both the socket file and the daemon's own
// socket label, so the socket is created with the web server's.
func TestPHPShieldEventSocketCarriesTheWebServerLabel(t *testing.T) {
	oldEnforce, oldAttr := selinuxEnforcePath, threadAttrDir
	t.Cleanup(func() { selinuxEnforcePath, threadAttrDir = oldEnforce, oldAttr })
	for _, tc := range []struct {
		name             string
		selinux, refused bool
		want             string
	}{
		{"no SELinux", false, false, ""},
		{"SELinux", true, false, "system_u:object_r:httpd_var_run_t:s0"},
		{"policy without the labels", true, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir) // Keep the socket name below the Unix path limit.
			selinuxEnforcePath, threadAttrDir = filepath.Join(dir, "enforce"), filepath.Join(dir, "attr")
			if tc.selinux {
				if err := os.WriteFile(selinuxEnforcePath, []byte("1"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.refused {
				if err := os.Mkdir(threadAttrDir, 0o700); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"fscreate", "sockcreate"} {
					if err := os.WriteFile(filepath.Join(threadAttrDir, name), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			listener, err := listenPHPShieldEventSocket("e.sock")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = listener.Close() }()
			file, _ := os.ReadFile(filepath.Join(threadAttrDir, "fscreate"))
			if string(file) != tc.want {
				t.Errorf("socket file label %q, want %q", file, tc.want)
			}
			sock, _ := os.ReadFile(filepath.Join(threadAttrDir, "sockcreate"))
			if want := map[bool]string{true: "system_u:system_r:httpd_t:s0"}[tc.want != ""]; string(sock) != want {
				t.Errorf("socket label %q, want %q", sock, want)
			}
		})
	}
}

// Writing a create context must never create a file itself, especially
// after the first attribute has already been set.
func TestPHPShieldEventSocketMissingSocketAttribute(t *testing.T) {
	dir := t.TempDir()
	oldEnforce, oldAttr := selinuxEnforcePath, threadAttrDir
	t.Cleanup(func() { selinuxEnforcePath, threadAttrDir = oldEnforce, oldAttr })
	selinuxEnforcePath, threadAttrDir = filepath.Join(dir, "enforce"), dir
	for _, name := range []string{"enforce", "fscreate"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	listener, err := listenPHPShieldEventSocket("e.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if _, err = os.Lstat(filepath.Join(dir, "sockcreate")); !os.IsNotExist(err) {
		t.Fatalf("created the absent socket attribute: %v", err)
	}
	called := false
	err = withPHPShieldSocketLabels(func() { called = true })
	if err == nil || called {
		t.Fatalf("bound with only one label: called = %v, err = %v", called, err)
	}
}

func TestPHPShieldLabelsAreConfinedToTheBindingThread(t *testing.T) {
	dir := t.TempDir()
	old := threadAttrDir
	t.Cleanup(func() { threadAttrDir = old })
	threadAttrDir = dir
	for _, name := range []string{"fscreate", "sockcreate"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	caller, err := os.Readlink("/proc/thread-self")
	if err != nil {
		t.Fatal(err)
	}
	var before, after string
	err = withPHPShieldSocketLabels(func() {
		before, _ = os.Readlink("/proc/thread-self")
		runtime.Gosched()
		after, _ = os.Readlink("/proc/thread-self")
	})
	if err != nil || before == "" || before == caller || before != after {
		t.Fatalf("calling thread %s, binding thread %s then %s, err = %v", caller, before, after, err)
	}
}
