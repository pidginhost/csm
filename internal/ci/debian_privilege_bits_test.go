//go:build linux

package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the container body with isolated apt files and fake package tools.
// sh is dash on Debian and Ubuntu, as in the images the script runs in. A tool
// can fail after producing plausible output.
func TestDebianPrivilegeBits(t *testing.T) {
	script, err := os.ReadFile("../../scripts/debian-privilege-bits.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, lists, ok := strings.Cut(string(script), "\nPKGS=")
	lists, _, end := strings.Cut(lists, "\nstatus=0")
	if !ok || !end {
		t.Fatal("missing source lists")
	}
	read := exec.Command("sh", "-ec", "PKGS="+lists+`printf '%s\n%s' "$PKGS" "$KNOWN"`)
	read.Dir = "../.."
	output, err := read.Output()
	if err != nil {
		t.Fatal(err)
	}
	pkgs, known, ok := strings.Cut(string(output), "\n")
	if !ok || !strings.Contains(pkgs, "bsdutils ") || !strings.Contains(pkgs, "libcrypt1 ") {
		t.Fatalf("bad package list: %q", pkgs)
	}
	_, tail, ok := strings.Cut(string(script), "<<'INNER'")
	body, _, end := strings.Cut(tail, "\nINNER\n")
	if !ok || !end {
		t.Fatal("missing container script")
	}
	_, body, _ = strings.Cut(body, "\n")
	for _, tc := range []struct {
		name, want string
	}{
		{"known", "complete, 2 of 2 packages, 2 bits"},
		{"fallback", "complete, 2 of 2 packages, 2 bits"},
		{"oldwall", "complete, 2 of 2 packages, 3 bits"},
		{"newwall", "MISSING /bin/wall:g from"},
		{"update", "INCOMPLETE"},
		{"warning", "INCOMPLETE"},
		{"skipped", "INCOMPLETE"},
		{"inventory", "INCOMPLETE"},
		{"malformed", "INCOMPLETE"},
		{"download", "INCOMPLETE"},
		{"short", "INCOMPLETE"},
		{"wrong", "INCOMPLETE"},
		{"empty", "INCOMPLETE"},
		{"nobits", "INCOMPLETE"},
		{"listing", "INCOMPLETE"},
		{"control", "INCOMPLETE"},
		{"missing", "MISSING /bin/new:g from"},
		{"postinst", "MISSING /bin/new:u from"},
		{"multiple", "MISSING /bin/other:u from"},
		{"continued", "MISSING /bin/other:u from"},
		{"symbolic", "MISSING /bin/new:g from"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, content string) {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0700); err != nil {
					t.Fatal(err)
				}
			}
			write("etc/os-release", "ID=ubuntu\nVERSION_ID=20.04\nVERSION_CODENAME=focal\n")
			if tc.name == "newwall" {
				write("etc/os-release", "ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n")
			}
			write("etc/apt/sources.list", "")
			write("apt-get", `#!/bin/sh
if [ "$1" = update ]; then
	case $CASE in
		update) exit 100 ;;
		warning) echo "W: Some index files failed to download." ;;
		skipped) echo "N: Skipping acquire of configured file 'main/binary-amd64/Packages'" ;;
		fallback) grep -q old-releases "$ROOT/etc/apt/sources.list" || exit 100 ;;
	esac
	exit 0
fi
[ "$1" = download ] || exit 2
if [ "$CASE" = short ] && [ "$3" = sudo=1 ]; then exit 0; fi
touch "${3%=*}_1_amd64.deb"
[ "$CASE" != download ]
`)
			write("apt-cache", `#!/bin/sh
echo 'sudo | 1 | http://example.org focal/main amd64 Packages'
[ "$CASE" != inventory ] || exit 1
echo 'cron | 1 | http://example.org focal/main amd64 Packages'
if [ "$CASE" = malformed ]; then echo 'partial'; fi
`)
			write("dpkg-deb", `#!/bin/sh
case "$1" in
-c)
	[ "$CASE" != empty ] || exit 0
	if [ "$CASE" = nobits ]; then echo 'drwxr-xr-x root/root 0 2020-01-01 10:00 ./'; exit 0; fi
	echo '-rwsr-xr-x root/root 100 2020-01-01 10:00 ./usr/bin/sudo'
	case $CASE in
		*wall) echo '-rwxr-sr-x root/tty 100 2020-01-01 10:00 ./usr/bin/wall' ;;
	esac
	if [ "$CASE" = missing ]; then echo '-rwxr-Sr-x root/root 100 2020-01-01 10:00 ./usr/bin/new'; fi
	[ "$CASE" != listing ] ;;
-e)
	mkdir -p "$3" || exit 1
	[ "$CASE" != control ] || exit 1
	version=1
	if [ "$CASE" = wrong ]; then version=2; fi
	printf 'Package: %s\nVersion: %s\n' "${2%%_*}" "$version" > "$3/control"
	[ "$2" = cron_1_amd64.deb ] || exit 0
	[ "$CASE" != nobits ] || exit 0
	echo 'dpkg-statoverride --add root crontab 2755 /usr/bin/crontab' > "$3/postinst"
	case $CASE in
		postinst) echo 'chmod 06755 "/usr/bin/new"' ;;
		multiple) echo 'chmod u+s /usr/bin/sudo /usr/bin/other' ;;
		continued) printf '%s\n' 'chmod \' '  04755 /usr/bin/other' ;;
		symbolic) echo 'chmod u+s,g+s /usr/bin/new' ;;
	esac >> "$3/postinst" ;;
*) exit 2 ;;
esac
`)
			run := strings.NewReplacer("/etc/", dir+"/etc/", "/debs", dir+"/debs", "/tmp/", dir+"/").Replace(body)
			cmd := exec.Command("sh", "-c", run)
			cmd.Dir = dir
			cmd.Env = []string{"ROOT=" + dir, "CASE=" + tc.name, "PATH=" + dir + ":/usr/bin:/bin",
				"PKGS=" + pkgs, "KNOWN=" + known}
			out, err := cmd.CombinedOutput()
			success := strings.HasPrefix(tc.want, "complete")
			if (err == nil) != success || !strings.Contains(string(out), tc.want) ||
				(tc.want == "INCOMPLETE" && strings.Contains(string(out), ": complete")) {
				t.Fatalf("want %q, got %v\n%s", tc.want, err, out)
			}
		})
	}
}
