package checks

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// pkgVerifyTimeout bounds the synchronous package-manager re-check a Re-check
// click runs.
var pkgVerifyTimeout = 30 * time.Second

// pkgNameRe is the safe character set for a package name passed as an argument
// to rpm/dpkg/debsums. Findings carry CSM-generated package names, but the
// re-check still validates before exec so a malformed name can never inject.
var pkgNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:~-]*$`)

const (
	modifiedPackageFile   = "Modified system binary or library: "
	privilegedPackageFile = "Unexpected setuid or setgid bit on packaged file: "
)

// parsePkgIntegrityFinding extracts the file and package from an
// rpm_integrity / dpkg_integrity message: "<prefix><file> (package: <pkg>)".
func parsePkgIntegrityFinding(prefix, message string) (file, pkg string, ok bool) {
	rest, ok := strings.CutPrefix(message, prefix)
	if !ok {
		return "", "", false
	}
	const sep = " (package: "
	i := strings.LastIndex(rest, sep)
	if i < 0 || !strings.HasSuffix(rest, ")") {
		return "", "", false
	}
	file = rest[:i]
	pkg = strings.TrimSpace(rest[i+len(sep) : len(rest)-1])
	if file == "" || pkg == "" {
		return "", "", false
	}
	return file, pkg, true
}

// recheck repeats the package check behind one finding and resolves it only on
// a complete answer that no longer names the file. The finding already
// classified the file, so losing its executable mode or being removed does not
// clear a reported change.
func (t packageTools) recheck(message string) VerifyResult {
	file, pkg, modified := parsePkgIntegrityFinding(modifiedPackageFile, message)
	if !modified {
		var ok bool
		if file, pkg, ok = parsePkgIntegrityFinding(privilegedPackageFile, message); !ok {
			return VerifyResult{Checked: false, Detail: "could not parse the package finding"}
		}
	}
	if !pkgNameRe.MatchString(pkg) {
		return VerifyResult{Checked: false, Detail: "package name in finding is not auto-verifiable"}
	}

	ctx, cancel := context.WithTimeout(context.Background(), pkgVerifyTimeout)
	defer cancel()
	var flagged bool
	complete := true
	if modified {
		var changes []packageFileChange
		changes, complete = t.verify(ctx, pkg, file)
		flagged = slices.ContainsFunc(changes, func(c packageFileChange) bool { return c.path == file })
	}
	if complete && !flagged {
		// A package can still be installed after it has stopped listing
		// this file. Silence about an unlisted file proves nothing.
		packages, inventoried := t.installed(ctx, []string{pkg})
		listed := false
		for _, p := range packages {
			if _, ok := p.bits[file]; !ok {
				continue
			}
			listed = true
			if !modified {
				added, unknown, examined := p.addedPrivilegeBits()
				flagged = flagged || slices.Contains(added, file)
				complete = complete && examined && !slices.Contains(unknown, file)
			}
		}
		complete = complete && inventoried && listed
	}
	switch {
	case flagged:
		return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("%s still differs from package %s", file, pkg)}
	case ctx.Err() != nil:
		return VerifyResult{Checked: false, Detail: "package verification timed out (try again, or wait for the next scan)"}
	case !complete:
		return VerifyResult{Checked: false, Detail: fmt.Sprintf("could not verify package %s (try again, or wait for the next scan)", pkg)}
	}
	return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf("%s matches package %s", file, pkg)}
}
