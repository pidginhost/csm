package checks

import (
	"fmt"
	"strings"
	"testing"
)

func FuzzFromCharCodeHidesText(f *testing.F) {
	f.Add("String.fromCharCode(38)", uint16(65))
	f.Add("/*", uint16('&'))
	f.Add("String . fromCharCode(", uint16(0))
	f.Fuzz(func(t *testing.T, prefix string, code uint16) {
		call := fmt.Sprintf("String . fromCharCode(0x%X)", code)
		want := !strings.ContainsRune("\r\n&'\"", rune(code))
		if got := fromCharCodeHidesText(call); got != want {
			t.Fatalf("code %d: hides text = %t, want %t", code, got, want)
		}
		if want && !fromCharCodeHidesText(prefix+"\n"+call) {
			t.Fatalf("a preceding fragment hid a call producing code %d", code)
		}
	})
}
