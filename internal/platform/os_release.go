package platform

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type PackageFormat string
type PackageManager string

const (
	FormatRPM   PackageFormat  = "rpm"
	FormatDeb   PackageFormat  = "deb"
	ManagerDNF  PackageManager = "dnf"
	ManagerDNF5 PackageManager = "dnf5"
	ManagerAPT  PackageManager = "apt"
)

// PackageFormat controls integrity checks. An RPM database does not imply DNF.
func (i Info) PackageFormat() PackageFormat {
	switch {
	case i.layout != OSUnknown:
		return i.packages
	case i.IsRHELFamily():
		return FormatRPM
	case i.IsDebianFamily():
		return FormatDeb
	}
	return ""
}

// PackageManager selects the update probe independently of the web layout.
func (i Info) PackageManager() PackageManager {
	if i.layout != OSUnknown || i.updates != "" {
		return i.updates
	}
	switch i.PackageFormat() {
	case FormatRPM:
		return ManagerDNF
	case FormatDeb:
		return ManagerAPT
	}
	return ""
}

func detectOS(i *Info) {
	f, err := os.Open("/etc/os-release")
	if os.IsNotExist(err) {
		f, err = os.Open("/usr/lib/os-release")
	}
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	readOSRelease(i, f, exec.LookPath)
}

// Only borrow layout and package hints from ID_LIKE. Version and lifecycle
// always belong to the actual distribution. Never source os-release as shell.
func readOSRelease(i *Info, r io.Reader, lookup func(string) (string, error)) {
	var id, like, version, end string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		key, val, ok := strings.Cut(strings.TrimSpace(scanner.Text()), "=")
		if !ok {
			continue
		}
		val = strings.Trim(val, `"'`)
		switch key {
		case "ID":
			id = strings.ToLower(val)
		case "ID_LIKE":
			like = strings.ToLower(val)
		case "VERSION_ID":
			version = val
		case "SUPPORT_END":
			end = val
		}
	}
	if scanner.Err() != nil || id == "" || strings.Trim(id, "abcdefghijklmnopqrstuvwxyz0123456789._-") != "" {
		return
	}
	i.OS, i.OSVersion, i.SupportEnd = OSFamily(id), version, end
	if !i.IsRHELFamily() && !i.IsDebianFamily() {
		i.layout = compatibleLayout(like)
	}
	// Keep known distributions on their normal probes even if the tools
	// are missing: the caller reports that as incomplete coverage.
	switch i.layout {
	case OSRHEL:
		if _, err := lookup("rpm"); err == nil {
			i.packages = FormatRPM
		}
	case OSDebian:
		if _, err := lookup("dpkg"); err == nil {
			i.packages = FormatDeb
			if _, err := lookup("apt-cache"); err == nil {
				i.updates = ManagerAPT
			}
		}
	}
	if i.PackageFormat() == FormatRPM {
		if path, err := lookup("dnf"); err == nil {
			i.updates = ManagerDNF
			if real, err := filepath.EvalSymlinks(path); err == nil && filepath.Base(real) == "dnf5" {
				i.updates = ManagerDNF5
			}
		}
	}
}

func compatibleLayout(like string) OSFamily {
	for _, parent := range strings.Fields(like) {
		candidate := Info{OS: OSFamily(parent)}
		switch {
		case candidate.IsRHELFamily():
			return OSRHEL
		case candidate.IsDebianFamily():
			return OSDebian
		}
	}
	return OSUnknown
}
