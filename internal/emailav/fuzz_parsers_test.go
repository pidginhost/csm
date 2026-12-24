package emailav

import (
	"strings"
	"testing"
)

func FuzzClamdResponse(f *testing.F) {
	f.Add("stream: OK")
	f.Add("stream: Test FOUND")
	f.Add("stream: ERROR")
	f.Fuzz(func(t *testing.T, response string) {
		v, err := parseClamdResponse(response)
		if err != nil && (v.Infected || v.Signature != "") {
			t.Fatal("error retained a detection")
		}
		if v.Infected && (v.Severity != "critical" || !strings.Contains(response, v.Signature)) {
			t.Fatal("invalid detection")
		}
		v, err = parseClamdResponse("stream: " + response + " FOUND")
		if err != nil || !v.Infected || v.Signature != response {
			t.Fatal("lost signature")
		}
	})
}
