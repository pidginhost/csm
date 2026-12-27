package alert

import "testing"

// The text redaction used for alert bodies picks up the command-line rules
// too, so log excerpts that quote a command are covered as well.
func TestRedactSensitiveCoversCommandLineSecrets(t *testing.T) {
	in := "cmdline: mysqldump -pS3cr3t shop_db"
	if got := redactSensitive(in); got != "cmdline: mysqldump -p[REDACTED] shop_db" {
		t.Fatalf("redactSensitive(%q) = %q", in, got)
	}
}
