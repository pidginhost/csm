package txn

import (
	"os"
	"path"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/antispam"
)

const srsInclude = "/var/cpanel/exim_hidden/srs_config"

func withInclude(t *testing.T, content string) *fakeHost {
	t.Helper()
	f := newFake(t)
	f.include = srsInclude
	if content != "" {
		if err := os.MkdirAll(f.root+path.Dir(srsInclude), 0o700); err != nil {
			t.Fatal(err)
		}
		writeTest(t, f.root+srsInclude, content, 0o600)
	}
	f.build()
	return f
}

// cPanel's SRS option includes a root-only file of macro definitions. CSM
// follows it to verify the rebuilt configuration, and on the next pass sees
// nothing to repair.
func TestApplyFollowsMacroOnlyInclude(t *testing.T) {
	for name, content := range map[string]string{"present": "SRSENABLED = 1\nSRS_SECRET = x\n", "missing": ""} {
		t.Run(name, func(t *testing.T) {
			f := withInclude(t, content)
			wantOK(t, f.host().Apply(enforce()))
			f.reset()
			wantOK(t, f.host().Apply(enforce()))
			if n := f.count(BuildEximConf); n != 0 {
				t.Errorf("a followed include rebuilt exim.conf %d times", n)
			}
		})
	}
}

func TestApplyRollbackFollowsMacroOnlyInclude(t *testing.T) {
	f := withInclude(t, "SRS_SECRET = x\n")
	f.fail["systemctl reload exim.service"] = []int{1}
	r := f.host().Apply(enforce())
	if r.OK || r.FailedStep != StepEximReload || r.Rollback != antispam.RollbackVerified {
		t.Fatalf("result %+v, want a verified rollback of %s", r, StepEximReload)
	}
}

func TestApplyRefusesIncludeWithStatements(t *testing.T) {
	f := withInclude(t, "SRS_SECRET = x\ndeny message = x\n")
	if r := f.host().Apply(enforce()); r.OK || r.FailedStep != StepEximBuild {
		t.Fatalf("result %+v, want failure at %s", r, StepEximBuild)
	}
}

func TestApplyFollowsLinkedMacroOnlyInclude(t *testing.T) {
	f := withInclude(t, "SRSENABLED = 1\n")
	p := f.root + srsInclude
	if err := os.Rename(p, p+".local"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path.Base(p)+".local", p); err != nil {
		t.Fatal(err)
	}
	wantOK(t, f.host().Apply(enforce()))
}

func TestApplyChecksIncludedValuesAfterBuild(t *testing.T) {
	for name, value := range map[string]string{"score": "log_message = $spam_score_int", "cutthrough": "control = cutthrough_delivery"} {
		t.Run(name, func(t *testing.T) {
			f := withInclude(t, "OPTION = log_message = before\n")
			writeTest(t, f.root+antispam.HookPostPath, "warn OPTION\n", 0o644)
			f.onCall = func(line string) {
				if strings.HasPrefix(line, BuildEximConf) {
					writeTest(t, f.root+srsInclude, "OPTION = "+value+"\n", 0o600)
				}
			}
			r := f.host().Apply(enforce())
			if r.OK || r.FailedStep != StepEximBuild || !strings.Contains(r.Error, name) || r.Rollback != antispam.RollbackVerified || f.count("systemctl reload exim") != 0 {
				t.Fatal("unsafe included value was accepted after rebuild")
			}
		})
	}
}
