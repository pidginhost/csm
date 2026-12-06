package txn

import (
	"os"
	"path"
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
