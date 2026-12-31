package daemon

import (
	"os"
	"path/filepath"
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
			dir, err := os.MkdirTemp("", "s")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			selinuxEnforcePath, threadAttrDir = filepath.Join(dir, "enforce"), filepath.Join(dir, "attr")
			if tc.selinux {
				if err = os.WriteFile(selinuxEnforcePath, []byte("1"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.refused {
				if err = os.Mkdir(threadAttrDir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			listener, err := listenPHPShieldEventSocket(filepath.Join(dir, "e.sock"))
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
