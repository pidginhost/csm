package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParsePkgIntegrityFinding(t *testing.T) {
	file, pkg, ok := parsePkgIntegrityFinding(modifiedPackageFile, "Modified system binary or library: /usr/bin/passwd (package: passwd)")
	if !ok || file != "/usr/bin/passwd" || pkg != "passwd" {
		t.Fatalf("parse = (%q, %q, %v)", file, pkg, ok)
	}
	if _, _, ok := parsePkgIntegrityFinding(modifiedPackageFile, "something else"); ok {
		t.Error("unrelated message should not parse")
	}
}

// Supply the file lists and checksums so only the verifier result can
// prevent resolution of this finding.
func withPasswdVerifier(t *testing.T, command, output string, err error) {
	t.Helper()
	withPackageTools(t, command == "debsums -c passwd", map[string]toolReply{
		"rpm -q":                           {"csm rpm 100755 /usr/bin/rpm\ncsm passwd 104755 /usr/bin/passwd\n", nil},
		"dpkg-query -W":                    {"csm dpkg installed\n /usr/bin/dpkg\ncsm passwd installed\n /usr/bin/passwd\n", nil},
		"dpkg-query --control-path passwd": {checksumList(t), nil},
		command:                            {output, err},
	})
}

func TestVerifyRPMIntegrityCleanResolved(t *testing.T) {
	withPasswdVerifier(t, "rpm -V passwd", "", nil)

	res := VerifyFinding("rpm_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if !res.Checked || !res.Resolved {
		t.Fatalf("clean package should verify resolved, got %+v", res)
	}
}

func TestVerifyRPMIntegrityFileGoneResolved(t *testing.T) {
	withPasswdVerifier(t, "rpm -V passwd", "S.5....T.  /usr/bin/somethingelse\n", packageExit(t, 1))

	res := VerifyFinding("rpm_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if !res.Checked || !res.Resolved {
		t.Fatalf("target no longer modified should verify resolved, got %+v", res)
	}
}

func TestVerifyRPMIntegrityStillModifiedUnresolved(t *testing.T) {
	withPasswdVerifier(t, "rpm -V passwd", "S.5....T.  /usr/bin/passwd\n", packageExit(t, 1))

	res := VerifyFinding("rpm_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if !res.Checked || res.Resolved {
		t.Fatalf("still-modified file should verify unresolved, got %+v", res)
	}
}

func TestVerifyRPMIntegrityCommandFailureNotResolved(t *testing.T) {
	withPasswdVerifier(t, "rpm -V passwd", "", errors.New("command failed"))

	res := VerifyFinding("rpm_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if res.Checked || res.Resolved {
		t.Fatalf("rpm failure must not verify resolved, got %+v", res)
	}
}

func TestVerifyRPMIntegrityCommandErrorOutputNotResolved(t *testing.T) {
	withPasswdVerifier(t, "rpm -V passwd", "rpm: package passwd is not installed\n", packageExit(t, 1))

	res := VerifyFinding("rpm_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if res.Checked || res.Resolved {
		t.Fatalf("rpm error output must not verify resolved, got %+v", res)
	}
}

func TestVerifyRPMIntegrityManifestLikeErrorOutputNotResolved(t *testing.T) {
	withPasswdVerifier(t, "rpm -V passwd", "......... not a verifier report\n", packageExit(t, 1))

	res := VerifyFinding("rpm_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if res.Checked || res.Resolved {
		t.Fatalf("manifest-like error output must not verify resolved, got %+v", res)
	}
}

func TestVerifyRPMIntegrityConfigOnlyOutputResolvesTarget(t *testing.T) {
	withPasswdVerifier(t, "rpm -V passwd", "S.5...... c /etc/passwd\n", packageExit(t, 1))

	res := VerifyFinding("rpm_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if !res.Checked || !res.Resolved {
		t.Fatalf("config-only output should resolve this target, got %+v", res)
	}
}

func TestVerifyRPMIntegrityTimeoutNotResolved(t *testing.T) {
	oldCmd := cmdExec
	oldTimeout := pkgVerifyTimeout
	pkgVerifyTimeout = time.Nanosecond
	SetCmdRunner(&mockCmd{
		runContext: func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
			<-ctx.Done()
			return nil, nil
		},
	})
	t.Cleanup(func() {
		pkgVerifyTimeout = oldTimeout
		SetCmdRunner(oldCmd)
	})

	res := VerifyFinding("rpm_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if res.Checked || res.Resolved {
		t.Fatalf("rpm timeout must not verify resolved, got %+v", res)
	}
}

func TestVerifyPkgIntegrityRejectsUnsafePackageNames(t *testing.T) {
	for _, checkType := range []string{"rpm_integrity", "dpkg_integrity"} {
		for _, pkg := range []string{"evil; rm -rf", "-rf", "../x", "bad name"} {
			t.Run(checkType+"/"+pkg, func(t *testing.T) {
				old := cmdExec
				calls := 0
				SetCmdRunner(&mockCmd{
					lookPath: func(string) (string, error) {
						calls++
						return "", nil
					},
					runContext: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
						calls++
						return nil, nil
					},
				})
				t.Cleanup(func() { SetCmdRunner(old) })

				msg := fmt.Sprintf("Modified system binary or library: /usr/bin/x (package: %s)", pkg)
				res := VerifyFinding(checkType, msg, "")
				if res.Checked || res.Resolved {
					t.Fatalf("unsafe package name should not auto-verify, got %+v", res)
				}
				if calls != 0 {
					t.Fatalf("package verifier must not exec with unsafe package name, got %d calls", calls)
				}
			})
		}
	}
}

func TestVerifyDpkgIntegrityDebsumsStillModifiedUnresolved(t *testing.T) {
	withPasswdVerifier(t, "debsums -c passwd", "/usr/bin/passwd\n", packageExit(t, 2))

	res := VerifyFinding("dpkg_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if !res.Checked || res.Resolved {
		t.Fatalf("debsums still-modified should verify unresolved, got %+v", res)
	}
}

func TestVerifyDpkgIntegrityDebsumsOtherFileResolved(t *testing.T) {
	withPasswdVerifier(t, "debsums -c passwd", "/usr/bin/somethingelse\n", packageExit(t, 2))

	res := VerifyFinding("dpkg_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if !res.Checked || !res.Resolved {
		t.Fatalf("debsums should resolve when another file is reported, got %+v", res)
	}
}

func TestVerifyDpkgIntegrityDebsumsErrorOutputNotResolved(t *testing.T) {
	withPasswdVerifier(t, "debsums -c passwd", "debsums: package passwd is not installed\n", packageExit(t, 2))

	res := VerifyFinding("dpkg_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if res.Checked || res.Resolved {
		t.Fatalf("debsums error output must not verify resolved, got %+v", res)
	}
}

func TestVerifyDpkgIntegrityDebsumsCommandFailureNotResolved(t *testing.T) {
	withPasswdVerifier(t, "debsums -c passwd", "", errors.New("command failed"))

	res := VerifyFinding("dpkg_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if res.Checked || res.Resolved {
		t.Fatalf("debsums failure must not verify resolved, got %+v", res)
	}
}

func TestVerifyDpkgIntegrityDpkgVerifyCleanResolved(t *testing.T) {
	withPasswdVerifier(t, "dpkg --verify passwd", "", nil)

	res := VerifyFinding("dpkg_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if !res.Checked || !res.Resolved {
		t.Fatalf("dpkg --verify clean should verify resolved, got %+v", res)
	}
}

func TestVerifyDpkgIntegrityDpkgVerifyStillModifiedUnresolved(t *testing.T) {
	withPasswdVerifier(t, "dpkg --verify passwd", "??5??????  /usr/bin/passwd\n", packageExit(t, 1))

	res := VerifyFinding("dpkg_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if !res.Checked || res.Resolved {
		t.Fatalf("dpkg --verify still-modified should verify unresolved, got %+v", res)
	}
}

func TestVerifyDpkgIntegrityDpkgVerifyOtherFileResolved(t *testing.T) {
	withPasswdVerifier(t, "dpkg --verify passwd", "??5??????  /usr/bin/somethingelse\n", packageExit(t, 1))

	res := VerifyFinding("dpkg_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if !res.Checked || !res.Resolved {
		t.Fatalf("dpkg --verify should resolve when another file is reported, got %+v", res)
	}
}

func TestVerifyDpkgIntegrityDpkgVerifyErrorOutputNotResolved(t *testing.T) {
	withPasswdVerifier(t, "dpkg --verify passwd", "dpkg-query: package 'passwd' is not installed\n", packageExit(t, 1))

	res := VerifyFinding("dpkg_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if res.Checked || res.Resolved {
		t.Fatalf("dpkg --verify error output must not verify resolved, got %+v", res)
	}
}

func TestVerifyDpkgIntegrityDpkgVerifyCommandFailureNotResolved(t *testing.T) {
	withPasswdVerifier(t, "dpkg --verify passwd", "", errors.New("command failed"))

	res := VerifyFinding("dpkg_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if res.Checked || res.Resolved {
		t.Fatalf("dpkg --verify failure must not verify resolved, got %+v", res)
	}
}

func TestPackageReverifyKeepsReportedChangesWithoutExecutableMode(t *testing.T) {
	for _, exists := range []bool{false, true} {
		t.Run(fmt.Sprintf("exists=%v", exists), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "previously-executable")
			if exists {
				if err := os.WriteFile(path, []byte("modified"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, tc := range []struct {
				name, check, command, output string
			}{
				{"rpm", "rpm_integrity", "rpm -V", "S.5....T.  " + path + "\n"},
				{"dpkg", "dpkg_integrity", "dpkg --verify", "??5??????  " + path + "\n"},
				{"debsums", "dpkg_integrity", "debsums -c", path + "\n"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					withPackageTools(t, tc.name == "debsums", map[string]toolReply{tc.command: {tc.output, packageExit(t, 1)}, "dpkg-query --": {out: checksumList(t)}})
					result := VerifyFinding(tc.check, modifiedPackageFile+path+" (package: passwd)", "")
					if !result.Checked || result.Resolved {
						t.Fatalf("reported change was cleared after file mode or existence changed: %+v", result)
					}
				})
			}
		})
	}
}
