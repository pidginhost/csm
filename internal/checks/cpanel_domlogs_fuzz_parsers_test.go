package checks

import "testing"

func FuzzCPanelDomlogRotation(f *testing.F) {
	f.Add("example.com")
	f.Add("shop.example.com-ssl_log")
	f.Add("")
	f.Fuzz(func(t *testing.T, name string) {
		for _, suffix := range []string{".1", ".gz", ".1.gz", "-bytes_log"} {
			if cPanelAccessLogName(name + suffix) {
				t.Fatalf("accepted non-access log %q", name+suffix)
			}
		}
	})
}
