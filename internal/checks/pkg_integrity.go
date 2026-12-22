package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/alert"
)

const privilegeBits = os.ModeSetuid | os.ModeSetgid

// packagedFiles is an installed package with the setuid and setgid bits it
// ships for each of its files.
type packagedFiles struct {
	name string
	bits map[string]os.FileMode
}

// packageFileChange is a file a package verifier reported.
type packageFileChange struct {
	path    string
	flags   string // empty for debsums, which prints paths only
	missing bool
}

// packageTools is one package family's way to list and verify packages. Both
// functions return false when the answer may not be the whole one.
type packageTools struct {
	check     string
	installed func(ctx context.Context, names []string) ([]packagedFiles, bool)
	verify    func(ctx context.Context, pkg string) ([]packageFileChange, bool)
}

var rpmTools = packageTools{check: "rpm_integrity", installed: rpmInstalled, verify: rpmVerify}
var debianTools = packageTools{check: "dpkg_integrity", installed: debianInstalled, verify: debianVerify}

// checkPackages verifies the installed packages among names. Anything short of
// a full answer marks the check incomplete, so earlier findings stay.
func (t packageTools) checkPackages(ctx context.Context, names []string) []alert.Finding {
	var findings []alert.Finding
	report := func(format, path, pkg, details string) {
		findings = append(findings, alert.Finding{
			Severity: alert.Critical,
			Check:    t.check,
			Message:  fmt.Sprintf(format, path, pkg),
			Details:  details,
		})
	}
	packages, complete := t.installed(ctx, names)
	for _, pkg := range packages {
		changes, verified := t.verify(ctx, pkg.name)
		for _, change := range changes {
			// Report any tampered executable or shared library regardless of
			// its directory.
			if !change.missing && looksExecutableOrLibrary(change.path) {
				report(modifiedPackageFile+"%s (package: %s)", change.path, pkg.name, change.details(t.check))
			}
		}
		added, examined := pkg.addedPrivilegeBits()
		for _, path := range added {
			report(privilegedPackageFile+"%s (package: %s)", path, pkg.name,
				"The package does not ship this file with that bit. A program with it runs with the rights of the file's owner or group.")
		}
		complete = complete && verified && examined
	}
	if !complete {
		markCheckIncomplete(ctx, "rpm_integrity")
	}
	return findings
}

func (c packageFileChange) details(check string) string {
	switch {
	case c.flags == "":
		return "debsums reported md5 mismatch against the package manifest."
	case check == "dpkg_integrity":
		return "dpkg --verify flags: " + c.flags
	}
	return "RPM verification flags: " + c.flags
}

// addedPrivilegeBits lists the files carrying a setuid or setgid bit their
// package does not ship.
func (p packagedFiles) addedPrivilegeBits() (added []string, complete bool) {
	complete = true
	for path, shipped := range p.bits {
		info, err := osFS.Lstat(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				complete = false
			}
			continue
		}
		if info.Mode().IsRegular() && info.Mode()&privilegeBits&^shipped != 0 {
			added = append(added, path)
		}
	}
	slices.Sort(added)
	return added, complete
}

// runPackageTool returns the tool's untranslated output. The service inherits
// the host's language, and rpm translates the lines parsed here.
func runPackageTool(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := cmdExec.RunContext(ctx, "env", append([]string{"LC_ALL=C", name}, args...)...)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return out, err
}

// inventoryMark starts every line the queries below print themselves.
const inventoryMark = "csm "

// rpmInstalled asks for rpm's own package too: over a damaged or empty
// database rpm calls every package "not installed", its own included.
func rpmInstalled(ctx context.Context, names []string) ([]packagedFiles, bool) {
	args := append([]string{"-q", "--qf", `[` + inventoryMark + `%{=NAME} %{FILEMODES:octal} %{FILENAMES}\n]`, "rpm"}, names...)
	// The exit status only counts the packages that are not installed.
	out, err := runPackageTool(ctx, "rpm", args...)
	complete := !killed(err)
	found := map[string]map[string]os.FileMode{}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "error:") {
			complete = false
		}
		entry, ok := strings.CutPrefix(line, inventoryMark)
		if !ok {
			continue
		}
		fields := strings.SplitN(entry, " ", 3)
		if len(fields) != 3 {
			complete = false
			continue
		}
		mode, err := strconv.ParseUint(fields[1], 8, 32)
		if err != nil {
			complete = false
			continue
		}
		if found[fields[0]] == nil {
			found[fields[0]] = map[string]os.FileMode{}
		}
		// Two architectures of one package can share a file.
		found[fields[0]][fields[2]] |= rpmPrivilegeBits(mode)
	}
	if found["rpm"] == nil {
		return nil, false
	}
	var packages []packagedFiles
	for _, name := range names {
		if bits := found[name]; bits != nil {
			packages = append(packages, packagedFiles{name: name, bits: bits})
		}
	}
	return packages, complete
}

func rpmPrivilegeBits(mode uint64) os.FileMode {
	var bits os.FileMode
	if mode&0o4000 != 0 {
		bits |= os.ModeSetuid
	}
	if mode&0o2000 != 0 {
		bits |= os.ModeSetgid
	}
	return bits
}

// debianInstalled asks for dpkg's own package too, because an absent status
// file reads as a host with no packages.
func debianInstalled(ctx context.Context, names []string) ([]packagedFiles, bool) {
	args := append([]string{"-W", "-f=" + inventoryMark + `${binary:Package} ${db:Status-Status}\n${db-fsys:Files}\n`, "dpkg"}, names...)
	// A package that is not installed is an error message here. Only standard
	// output is read, so it cannot land inside a file name.
	out, err := cmdExec.RunContextStdout(ctx, "env", append([]string{"LC_ALL=C", "dpkg-query"}, args...)...)
	complete, readable := !killed(err), false
	var packages []packagedFiles
	var current *packagedFiles
	for _, line := range strings.Split(string(out), "\n") {
		if entry, ok := strings.CutPrefix(line, inventoryMark); ok {
			current = nil
			name, status, _ := strings.Cut(entry, " ")
			switch {
			case name == "dpkg":
				readable = true
			case status == "not-installed" || status == "config-files":
			case status == "half-installed":
				// An interrupted unpack leaves files of two versions.
				complete = false
			default:
				packages = append(packages, packagedFiles{name: name, bits: map[string]os.FileMode{}})
				current = &packages[len(packages)-1]
			}
			continue
		}
		if path := strings.TrimPrefix(line, " "); current != nil && strings.HasPrefix(path, "/") {
			current.bits[path] = debianShippedPrivilegeBits(path)
		}
	}
	if !readable {
		return nil, false
	}
	for _, pkg := range packages {
		if len(pkg.bits) == 0 {
			complete = false
		}
	}
	return packages, complete
}

// debianPrivilegedPrograms are the programs in debianCriticalPackages that
// Debian 11 and later and Ubuntu 20.04 and later ship setuid or setgid. dpkg
// records no modes. dpkg-statoverride is not consulted: whoever can add a bit
// can add an override for it. Paths leave out /usr, which older releases do.
var debianPrivilegedPrograms = map[string]os.FileMode{
	"/bin/chage":                             os.ModeSetgid,
	"/bin/chfn":                              os.ModeSetuid,
	"/bin/chsh":                              os.ModeSetuid,
	"/bin/crontab":                           os.ModeSetgid,
	"/bin/expiry":                            os.ModeSetgid,
	"/bin/gpasswd":                           os.ModeSetuid,
	"/bin/mount":                             os.ModeSetuid,
	"/bin/newgrp":                            os.ModeSetuid,
	"/bin/passwd":                            os.ModeSetuid,
	"/bin/pkexec":                            os.ModeSetuid,
	"/bin/ssh-agent":                         os.ModeSetgid,
	"/bin/su":                                os.ModeSetuid,
	"/bin/sudo":                              os.ModeSetuid,
	"/bin/sudo.ws":                           os.ModeSetuid,
	"/bin/umount":                            os.ModeSetuid,
	"/lib/cargo/bin/su":                      os.ModeSetuid,
	"/lib/cargo/bin/sudo":                    os.ModeSetuid,
	"/lib/openssh/ssh-keysign":               os.ModeSetuid,
	"/lib/policykit-1/polkit-agent-helper-1": os.ModeSetuid,
	"/lib/polkit-1/polkit-agent-helper-1":    os.ModeSetuid,
	"/libexec/polkit-agent-helper-1":         os.ModeSetuid,
	"/sbin/pam_extrausers_chkpwd":            os.ModeSetgid,
	"/sbin/unix_chkpwd":                      os.ModeSetgid,
}

func debianShippedPrivilegeBits(path string) os.FileMode {
	return debianPrivilegedPrograms[strings.TrimPrefix(path, "/usr")]
}

func rpmVerify(ctx context.Context, pkg string) ([]packageFileChange, bool) {
	return parsePackageVerify(runPackageTool(ctx, "rpm", "-V", pkg, "--nodeps"))
}

// debianVerify prefers debsums, the Debian equivalent of rpm -V, and falls
// back to dpkg --verify, which every host has. Both call a package without a
// checksum list clean.
func debianVerify(ctx context.Context, pkg string) ([]packageFileChange, bool) {
	args := []string{"dpkg", "--verify", pkg}
	if _, err := cmdExec.LookPath("debsums"); err == nil {
		args = []string{"debsums", "-c", pkg}
	}
	changes, complete := parsePackageVerify(runPackageTool(ctx, args[0], args[1:]...))
	return changes, complete && hasChecksumList(ctx, pkg)
}

func hasChecksumList(ctx context.Context, pkg string) bool {
	out, err := runPackageTool(ctx, "dpkg-query", "--control-path", pkg, "md5sums")
	if err != nil {
		return false
	}
	info, err := osFS.Stat(strings.TrimSpace(string(out)))
	return err == nil && info.Size() > 0
}

// parsePackageVerify reads the output of rpm -V, dpkg --verify or debsums -c.
// Their exit status does not tell a changed file from a failure, so a non-zero
// one counts as an answer only when every line is a report about a file.
func parsePackageVerify(out []byte, err error) (changes []packageFileChange, complete bool) {
	reported, understood := false, true
	for _, line := range strings.Split(string(out), "\n") {
		// rpm warns about an old database format on every run and still
		// verifies. What it cannot do is an error.
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "warning:") {
			continue
		}
		change, ok := parsePackageVerifyLine(line)
		if !ok {
			understood = false
			continue
		}
		reported = true
		if change.path != "" {
			changes = append(changes, change)
		}
	}
	return changes, understood && !killed(err) && (err == nil || reported)
}

// killed reports whether a signal ended the command, which can leave its
// output looking whole.
func killed(err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() < 0
}

// parsePackageVerifyLine reads one report line. A file whose content is not
// expected to match, or did not change, comes back without a path. ok is false
// for anything that is not a finished verification of a file.
func parsePackageVerifyLine(line string) (change packageFileChange, ok bool) {
	if strings.HasPrefix(line, "/") {
		return packageFileChange{path: strings.TrimSpace(line)}, true
	}
	if rest, found := strings.CutPrefix(line, "debsums: missing file "); found {
		path, _, found := strings.Cut(rest, " (from ")
		return packageFileChange{path: path, missing: true}, found
	}
	if len(line) < 10 {
		return packageFileChange{}, false
	}
	flags, path := line[:9], strings.TrimSpace(line[9:])
	kind := ""
	if !strings.HasPrefix(path, "/") {
		kind, path, _ = strings.Cut(path, " ")
		path = strings.TrimSpace(path)
	}
	if !strings.HasPrefix(path, "/") || len(kind) > 1 {
		return packageFileChange{}, false
	}
	if flags == "missing  " {
		// A trailing reason means the file could not be examined.
		return packageFileChange{path: path, missing: true}, !strings.HasSuffix(path, ")")
	}
	if strings.Trim(flags, ".?SM5DLUGTP") != "" {
		return packageFileChange{}, false
	}
	// Configuration, documentation and files made at run time.
	if kind == "c" || kind == "d" || kind == "g" {
		return packageFileChange{}, true
	}
	// rpm prints "?" for a digest it could not read. dpkg prints it for every
	// test it does not make, starting with the size.
	if flags[2] == '?' && flags[0] != '?' {
		return packageFileChange{}, false
	}
	if !strings.ContainsAny(flags, "S5") {
		return packageFileChange{}, true
	}
	return packageFileChange{path: path, flags: flags}, true
}
