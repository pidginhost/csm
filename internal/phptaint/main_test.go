package phptaint

import "testing"

// Coverage counters together with race detection slow the analysis over 50
// times. The tests run without them at the full limit too.
func TestMain(m *testing.M) {
	if testing.CoverMode() != "" {
		sharedWorkLimit /= 4
	}
	m.Run()
}
