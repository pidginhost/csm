package checks

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
)

const (
	privilegeBits     = os.ModeSetuid | os.ModeSetgid
	dpkgChecksumScope = "checksums"
	dpkgModePrefix    = "mode:"
)

// dpkg lists files even on releases whose shipped modes are unknown.
// Keep that inventory for checksum verification and re-checks.
type packagedFiles struct {
	name       string
	bits       map[string]os.FileMode
	modesKnown bool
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
	verify    func(ctx context.Context, pkg, target string) ([]packageFileChange, bool)
}

var rpmTools = packageTools{check: "rpm_integrity", installed: rpmInstalled, verify: rpmVerify}

// Rechecks detect the platform on demand. Scans and repairs already have
// a snapshot and must use the same release throughout the operation.
var debianTools = packageTools{
	check:  "dpkg_integrity",
	verify: debianVerify,
	installed: func(ctx context.Context, names []string) ([]packagedFiles, bool) {
		return debianInstalled(ctx, names, platform.Detect())
	},
}

func debianToolsFor(info platform.Info) packageTools {
	tools := debianTools
	tools.installed = func(ctx context.Context, names []string) ([]packagedFiles, bool) {
		return debianInstalled(ctx, names, info)
	}
	return tools
}

// checkPackages verifies the installed packages among names. Anything short of
// a full answer marks the check incomplete, so earlier findings stay.
func (t packageTools) checkPackages(ctx context.Context, names []string) []alert.Finding {
	var findings []alert.Finding
	var unknownModes []string
	report := func(prefix, path, pkg, details string) {
		var scope string
		if t.check == "dpkg_integrity" {
			scope = dpkgChecksumScope
			if prefix == privilegedPackageFile {
				scope = dpkgModePrefix + path
			}
		}
		findings = append(findings, alert.Finding{
			Severity:      alert.Critical,
			Check:         t.check,
			CoverageScope: scope,
			Message:       fmt.Sprintf("%s%s (package: %s)", prefix, path, pkg),
			FilePath:      path,
			Details:       details,
		})
	}
	packages, complete := t.installed(ctx, names)
	for _, pkg := range packages {
		changes, verified := t.verify(ctx, pkg.name, "")
		for _, change := range changes {
			// Report any tampered executable or shared library regardless of
			// its directory.
			if change.missing {
				continue
			}
			program, inspected := looksExecutableOrLibrary(change.path)
			complete = complete && inspected
			if program {
				report(modifiedPackageFile, change.path, pkg.name, change.details(t.check))
			}
		}
		added, unknown, examined := pkg.addedPrivilegeBits()
		unknownModes = append(unknownModes, unknown...)
		for _, path := range added {
			report(privilegedPackageFile, path, pkg.name,
				"The package does not ship this file with that bit. A program with it runs with the rights of the file's owner or group.")
		}
		complete = complete && verified && examined
	}
	if !complete || ctx.Err() != nil {
		markCheckIncomplete(ctx, "rpm_integrity")
	} else if len(unknownModes) > 0 {
		// The contents and the mode can have separate findings on the
		// same file. A clean checksum retires only the former. A program
		// with neither bit set needs no release-specific mode table.
		markCheckPartial(ctx, "rpm_integrity")
		done := map[string]bool{dpkgChecksumScope: true}
		for _, pkg := range packages {
			for path := range pkg.bits {
				done[dpkgModePrefix+path] = true
			}
		}
		for _, path := range unknownModes {
			delete(done, dpkgModePrefix+path)
		}
		recordCompletedCoverageScopes(ctx, "rpm_integrity", done)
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

// An unknown package mode cannot prove a bit was added. Preserve earlier
// findings for that file without holding back unrelated checksum results.
func (p packagedFiles) addedPrivilegeBits() (added, unknown []string, complete bool) {
	complete = true
	for path, shipped := range p.bits {
		info, err := osFS.Lstat(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				complete = false
			}
			continue
		}
		if !info.Mode().IsRegular() || info.Mode()&privilegeBits == 0 {
			continue
		}
		if !p.modesKnown {
			unknown = append(unknown, path)
		} else if info.Mode()&privilegeBits&^shipped != 0 {
			added = append(added, path)
		}
	}
	slices.Sort(added)
	return added, unknown, complete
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

// A timeout, signal or pipe failure can leave a valid-looking partial report.
func packageExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	return -1
}

// An older database backend is usable. Other warnings can mean lost records.
func rpmBackendWarning(line string) bool {
	return line == "warning: Found bdb_ro Packages database while attempting sqlite backend: using bdb_ro backend." ||
		line == "warning: Found bdb Packages database while attempting sqlite backend: using bdb backend."
}

// rpmInstalled asks for rpm's own package too: over a damaged or empty
// database rpm calls every package "not installed", its own included.
func rpmInstalled(ctx context.Context, names []string) ([]packagedFiles, bool) {
	args := append([]string{"-q", "--qf", `[` + inventoryMark + `%{=NAME} %{FILEMODES:octal} %{FILENAMES}\n]`, "rpm"}, names...)
	out, err := runPackageTool(ctx, "rpm", args...)
	complete := true
	found := map[string]map[string]os.FileMode{}
	absent := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" || rpmBackendWarning(line) {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "package "); ok {
			name, valid := strings.CutSuffix(rest, " is not installed")
			if !valid || !slices.Contains(names, name) {
				complete = false
			} else {
				absent[name] = true
			}
			continue
		}
		entry, ok := strings.CutPrefix(line, inventoryMark)
		fields := strings.SplitN(entry, " ", 3)
		if !ok || len(fields) != 3 || !strings.HasPrefix(fields[2], "/") ||
			(fields[0] != "rpm" && !slices.Contains(names, fields[0])) {
			complete = false
			continue
		}
		mode, parseErr := strconv.ParseUint(fields[1], 8, 16)
		if parseErr != nil {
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
		bits := found[name]
		if (bits != nil) == absent[name] {
			complete = false
		}
		if bits != nil {
			packages = append(packages, packagedFiles{name: name, bits: bits, modesKnown: true})
		}
	}
	// Accept a general failure or a count of failed lookups only when
	// the output accounts for each missing package.
	code := packageExitCode(err)
	return packages, complete && (code == len(absent) || code == 1 && len(absent) > 0)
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
func debianInstalled(ctx context.Context, names []string, info platform.Info) ([]packagedFiles, bool) {
	args := append([]string{"-W", "-f=" + inventoryMark + `${binary:Package} ${db:Status-Status}\n${db-fsys:Files}\n`, "dpkg"}, names...)
	// Keep stderr separate so diagnostics cannot split a file name. Exit 1
	// can mean that some requested packages are unknown. Exit 2 is fatal.
	out, err := cmdExec.RunContextStdout(ctx, "env", append([]string{"LC_ALL=C", "dpkg-query"}, args...)...)
	seen := map[string]bool{}
	missing := false
	complete := err == nil
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		complete = true
		for _, line := range strings.Split(strings.TrimSpace(string(exit.Stderr)), "\n") {
			if line == "" {
				continue
			}
			name, ok := strings.CutPrefix(line, "dpkg-query: no packages found matching ")
			if !ok || !slices.Contains(names, name) {
				complete = false
				continue
			}
			seen[name] = true
			missing = true
		}
	}
	var packages []packagedFiles
	var current *packagedFiles
	release := string(info.OS) + ":" + info.OSVersion
	modesKnown := knownDebianPrivilegeBits(info)
	readable := false
	for _, line := range strings.Split(string(out), "\n") {
		if entry, ok := strings.CutPrefix(line, inventoryMark); ok {
			current = nil
			name, status, _ := strings.Cut(entry, " ")
			if name == "dpkg" {
				readable = status == "installed"
				continue
			}
			// binary:Package qualifies libraries with their architecture.
			base, _, _ := strings.Cut(name, ":")
			if !pkgNameRe.MatchString(name) || (!slices.Contains(names, base) && !slices.Contains(names, name)) {
				complete = false
				continue
			}
			seen[base], seen[name] = true, true
			switch status {
			case "not-installed", "config-files":
				missing = true
			case "installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending":
				packages = append(packages, packagedFiles{name: name, bits: map[string]os.FileMode{}, modesKnown: modesKnown})
				current = &packages[len(packages)-1]
			default:
				// An interrupted unpack can leave files of two versions.
				complete = false
			}
			continue
		}
		if line == "" {
			continue
		}
		path := strings.TrimPrefix(line, " ")
		if !strings.HasPrefix(path, "/") {
			complete = false
		} else if current != nil {
			var bits os.FileMode
			if modesKnown {
				bits = debianShippedPrivilegeBits(release, path)
			}
			current.bits[path] = bits
		}
	}
	if !readable {
		return nil, false
	}
	for _, name := range names {
		if !seen[name] {
			complete = false
		}
	}
	for _, pkg := range packages {
		if len(pkg.bits) == 0 {
			complete = false
		}
	}
	return packages, complete && (err == nil || missing) && ctx.Err() == nil
}

// debianPrivilegedPrograms are the programs in debianCriticalPackages that
// Debian 11 and later and Ubuntu 20.04 and later ship setuid or setgid. dpkg
// records no modes. dpkg-statoverride is not consulted: whoever can add a bit
// can add an override for it. Paths leave out /usr, which older releases do.
// scripts/debian-privilege-bits.sh compares the list with a release's packages.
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

	// Early bsdutils packages on these releases installed wall setgid tty.
	// Later releases dropped the bit before their first stable packages.
	"debian:11:/bin/wall":    os.ModeSetgid,
	"debian:12:/bin/wall":    os.ModeSetgid,
	"ubuntu:20.04:/bin/wall": os.ModeSetgid,
	"ubuntu:20.10:/bin/wall": os.ModeSetgid,
	"ubuntu:21.04:/bin/wall": os.ModeSetgid,
	"ubuntu:21.10:/bin/wall": os.ModeSetgid,
	"ubuntu:22.04:/bin/wall": os.ModeSetgid,
	"ubuntu:22.10:/bin/wall": os.ModeSetgid,
	"ubuntu:23.04:/bin/wall": os.ModeSetgid,
	"ubuntu:23.10:/bin/wall": os.ModeSetgid,
}

func debianShippedPrivilegeBits(release, path string) os.FileMode {
	path = strings.TrimPrefix(path, "/usr")
	return debianPrivilegedPrograms[path] | debianPrivilegedPrograms[release+":"+path]
}

func rpmVerify(ctx context.Context, pkg, _ string) ([]packageFileChange, bool) {
	out, err := runPackageTool(ctx, "rpm", "-V", pkg, "--nodeps")
	return parsePackageVerify("rpm", out, err)
}

// Both Debian tools can report success when the package has no checksums.
func debianVerify(ctx context.Context, pkg, target string) ([]packageFileChange, bool) {
	tool, option := "dpkg", "--verify"
	if _, err := cmdExec.LookPath("debsums"); err == nil {
		tool, option = "debsums", "-c"
	}
	out, err := runPackageTool(ctx, tool, option, pkg)
	changes, complete := parsePackageVerify(tool, out, err)
	return changes, complete && hasChecksumList(ctx, pkg, target)
}

// A nonempty file alone does not establish that the verifier had a
// checksum for the program being rechecked.
func hasChecksumList(ctx context.Context, pkg, target string) bool {
	out, err := runPackageTool(ctx, "dpkg-query", "--control-path", pkg, "md5sums")
	if err != nil {
		return false
	}
	path := strings.TrimSpace(string(out))
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "\n") {
		return false
	}
	f, err := osFS.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	found := false
	for scanner.Scan() {
		line := scanner.Text()
		if len(line) <= 34 || line[32:34] != "  " {
			return false
		}
		if _, err := hex.DecodeString(line[:32]); err != nil {
			return false
		}
		if target == "" || "/"+line[34:] == target {
			found = true
		}
	}
	return found && scanner.Err() == nil
}

// A mismatch exit counts as an answer only with a recognized report.
// Keep confirmed changes even if the command later failed.
func parsePackageVerify(tool string, out []byte, err error) (changes []packageFileChange, complete bool) {
	reported, understood := false, true
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" || (tool == "rpm" && rpmBackendWarning(line)) {
			continue
		}
		change, ok := parsePackageVerifyLine(tool, line)
		understood = understood && ok
		reported = reported || ok
		if change.path != "" {
			changes = append(changes, change)
		}
	}
	mismatch := 1
	if tool == "debsums" {
		mismatch = 2
	}
	return changes, understood && (err == nil || reported && packageExitCode(err) == mismatch)
}

func parsePackageVerifyLine(tool, line string) (packageFileChange, bool) {
	if tool == "debsums" {
		if strings.HasPrefix(line, "/") {
			return packageFileChange{path: line}, true
		}
		rest, ok := strings.CutPrefix(line, "debsums: missing file ")
		path, source, found := strings.Cut(rest, " (from ")
		if !ok || !found || !strings.HasPrefix(path, "/") || !strings.HasSuffix(source, " package)") {
			return packageFileChange{}, false
		}
		return packageFileChange{path: path, missing: true}, true
	}
	if len(line) < 10 || line[9] != ' ' {
		return packageFileChange{}, false
	}
	flags, path := line[:9], strings.TrimLeft(line[9:], " ")
	kind := ""
	if !strings.HasPrefix(path, "/") {
		kind, path, _ = strings.Cut(path, " ")
		path = strings.TrimLeft(path, " ")
	}
	switch kind {
	case "", "c", "d", "g", "l", "r", "a":
	default:
		return packageFileChange{}, false
	}
	if !strings.HasPrefix(path, "/") {
		return packageFileChange{}, false
	}
	if flags == "missing  " {
		// A trailing reason means the file could not be examined.
		return packageFileChange{path: path, missing: true}, !strings.HasSuffix(path, ")")
	}
	complete := true
	if tool == "dpkg" {
		// A type change alone (?M???????) carries no digest result.
		if flags != "??5??????" && flags != "?M5??????" {
			return packageFileChange{}, false
		}
	} else {
		// rpm uses '?' for a test it could not perform.
		const attributes = "SM5DLUGTP"
		for i := range len(flags) {
			if flags[i] == '?' {
				complete = false
			} else if flags[i] != '.' && flags[i] != attributes[i] {
				return packageFileChange{}, false
			}
		}
	}
	// Configuration, documentation and files made at run time. A program
	// replaced by a link has only the link flag set.
	if kind == "c" || kind == "d" || kind == "g" || !strings.ContainsAny(flags, "S5L") {
		return packageFileChange{}, complete
	}
	return packageFileChange{path: path, flags: flags}, complete
}
