package eximlog

import (
	"fmt"
	"strings"
	"testing"
)

func TestHiddenPeersKeepRepeatedEndpoints(t *testing.T) {
	junkHeloExim(t, true)
	var line strings.Builder
	line.WriteString(junkFailure + "(example) [192.0.2.1]:25 (other) [198.51.100.7]:5432 (")
	for i := range 20 {
		fmt.Fprintf(&line, "x) [203.0.113.%d]:25 (", i)
	}
	line.WriteString("example) [198.51.100.7]:5432: 535 Incorrect authentication data")
	got := AuthFailure(line.String())
	if got.ClientIP != "" || !strings.HasPrefix(got.HiddenPeers, "192.0.2.1, ...") || !strings.HasSuffix(got.HiddenPeers, ", 198.51.100.7") || strings.Count(got.HiddenPeers, ",") != 10 {
		t.Errorf("want both endpoints in the bounded list, got %+v", got)
	}
}
