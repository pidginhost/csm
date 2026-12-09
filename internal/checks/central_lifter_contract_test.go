package checks_test

import (
	"github.com/pidginhost/csm/internal/admissionowner"
	"github.com/pidginhost/csm/internal/checks"
)

var _ checks.CentralLifter = (*admissionowner.Owner)(nil)
var _ interface{ CentralIPs() []string } = (checks.ChallengeIPList)(nil)
