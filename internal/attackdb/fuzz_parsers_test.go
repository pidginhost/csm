package attackdb

import (
	"net"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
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

func FuzzFindingAttribution(f *testing.F) {
	f.Add("192.0.2.1:25", "/home/bob/test")
	f.Add("", "Account: bob")
	f.Fuzz(func(t *testing.T, source, details string) {
		record := alert.Finding{Check: "ssh_login_unknown_ip", SourceIP: source, TenantID: "alice", Details: details}
		if got := extractFindingAccount(record); got != "alice" {
			t.Fatalf("account %q", got)
		}
		if ip := extractFindingIP(record); ip != "" && (net.ParseIP(ip) == nil || source == "") {
			t.Fatalf("IP %q", ip)
		}
	})
}
