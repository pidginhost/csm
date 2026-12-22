package checks

import (
	"testing"
)

// changedPackageFiles lists the files the package verifier output names as
// changed, before the check looks at what kind of file each one is.
func changedPackageFiles(tool, output string) []string {
	changes, _ := parsePackageVerify(tool, []byte(output), nil)
	var paths []string
	for _, c := range changes {
		if !c.missing {
			paths = append(paths, c.path)
		}
	}
	return paths
}

func TestParseDpkgVerifyOutput_DetectsModifiedBinary(t *testing.T) {
	// Real dpkg --verify format: 9 attribute chars, space, path.
	output := "??5??????  /usr/bin/passwd"
	got := changedPackageFiles("dpkg", output)
	if len(got) != 1 || got[0] != "/usr/bin/passwd" {
		t.Errorf("changedPackageFiles() = %v, want [/usr/bin/passwd]", got)
	}
}

func TestParseDpkgVerifyOutput_SkipsConfigFiles(t *testing.T) {
	// Conffile marker: 'c' between flags and path.
	output := "??5?????? c /etc/ssh/sshd_config"
	got := changedPackageFiles("dpkg", output)
	if len(got) != 0 {
		t.Errorf("conffile should be skipped, got %v", got)
	}
}

func TestParseDpkgVerifyOutput_ReturnsNonConfigMismatch(t *testing.T) {
	// Parsing no longer filters by path; the check decides reporting by
	// file type. A non-conffile mismatch is returned at the parse layer.
	output := "??5??????  /usr/lib/x86_64-linux-gnu/libssl.so.3"
	got := changedPackageFiles("dpkg", output)
	if len(got) != 1 || got[0] != "/usr/lib/x86_64-linux-gnu/libssl.so.3" {
		t.Errorf("non-conffile mismatch should be returned, got %v", got)
	}
}

func TestParseDpkgVerifyOutput_MultipleFiles(t *testing.T) {
	output := `??5??????  /usr/bin/passwd
??5??????  /usr/sbin/sshd
??5?????? c /etc/passwd`
	got := changedPackageFiles("dpkg", output)
	if len(got) != 2 {
		t.Errorf("want 2 flagged files, got %d: %v", len(got), got)
	}
}

func TestParseDpkgVerifyOutput_EmptyOutput(t *testing.T) {
	got := changedPackageFiles("dpkg", "")
	if got != nil {
		t.Errorf("empty output should yield nil, got %v", got)
	}
}

func TestParseDpkgVerifyOutput_IgnoresNonFailureFlags(t *testing.T) {
	// T = mtime changed only — not a tampering signal for our purposes.
	output := "??T??????  /usr/bin/passwd"
	got := changedPackageFiles("dpkg", output)
	if len(got) != 0 {
		t.Errorf("mtime-only change should be ignored, got %v", got)
	}
}

func TestParseRpmVerifyOutput_DetectsModifiedBinary(t *testing.T) {
	output := "S.5......    /usr/sbin/sshd"
	got := changedPackageFiles("rpm", output)
	if len(got) != 1 || got[0] != "/usr/sbin/sshd" {
		t.Errorf("got %v, want [/usr/sbin/sshd]", got)
	}
}

func TestParseRpmVerifyOutput_SkipsConfigAndDoc(t *testing.T) {
	output := `S.5...... c /etc/passwd
S.5...... d /usr/share/doc/passwd/README`
	got := changedPackageFiles("rpm", output)
	if len(got) != 0 {
		t.Errorf("config and doc entries should be skipped, got %v", got)
	}
}
