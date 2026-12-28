package jstaint

import "testing"

// Coverage counters together with race detection slow the analysis over 50
// times. The tests run without them at the full limit too.
func TestMain(m *testing.M) {
	stateWorkLimit /= limitScale()
	m.Run()
}

// limitScale is how much smaller the work limit is, and with it the files that
// have to pass or reach it.
func limitScale() int {
	if testing.CoverMode() != "" {
		return 10
	}
	return 1
}
