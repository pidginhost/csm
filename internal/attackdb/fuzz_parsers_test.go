package attackdb

import (
	"strings"
	"testing"
)

func FuzzHomeAccountInMessage(f *testing.F) {
	f.Add("/home2/unfinished then /home12/carol/site")
	f.Add("/homework/foo/bar")
	f.Fuzz(func(t *testing.T, prefix string) {
		// Explicit account labels have a separate, higher-priority grammar.
		prefix = strings.ReplaceAll(prefix, ":", ";")
		text := prefix + "\n/home2/fixture/site"
		got := extractAccount(text, "")
		if got == "" || strings.ContainsAny(got, "/ \r\n\t") || !strings.Contains(text, "/"+got+"/") {
			t.Fatalf("path attribution %q is not a complete account component", got)
		}
	})
}
