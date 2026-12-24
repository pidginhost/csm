package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/modsec"
)

// The production readers, kept for the test that exercises them.
var productionDoctorHTTPRewrite, productionDoctorPlatformOverrides = doctorHTTPRewrite, doctorPlatformOverrides

// TestMain pins host reads a doctor test must not depend on: the test
// host's web server and mail relay are not the ones a test describes, and
// installing its platform overrides would change other tests' detection.
// A daemon running on the test host must not add its MFA checks, and the
// host's open connections must not add firewall warnings. Site discovery
// sees no running web server, and csm.service is not inspected.
// ModSecurity on the test host is not inspected either.
func TestMain(m *testing.M) {
	config.SetProcNetPath(filepath.Join(os.TempDir(), "csm-cmd-test-no-proc-net"))
	doctorPlatformOverrides = func(*config.Config) bool { return true }
	doctorHTTPRewrite = func(bool) checks.HTTPRewrite { return checks.HTTPRewrite{State: checks.RewriteNone} }
	checks.PinSiteDiscoveryForTest()
	readAccountServiceAccess = func() (accountServiceAccess, error) {
		return accountServiceAccess{}, errors.New("no service in tests")
	}
	doctorProbeSMTPRelay = func(*config.Config) error { return nil }
	doctorWebUIMFAList = func() (json.RawMessage, error) { return nil, errors.New("no daemon in tests") }
	doctorModSec = func(*config.Config) []DoctorCheck { return nil }
	os.Exit(modsec.RunTestsWithLockDir(m.Run))
}
