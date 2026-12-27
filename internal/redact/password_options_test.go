package redact

import (
	"strings"
	"testing"
)

func TestPasswordOptionVariants(t *testing.T) {
	for _, in := range []string{
		"wp config create --dbname=a --dbuser=b --dbpass=EXAMPLEPASS",
		"imapsync --password1 EXAMPLEPASS --password2 EXAMPLEPASS",
		"imapsync --password1=EXAMPLEPASS",
		"wget --ftp-password EXAMPLEPASS ftp://192.0.2.1/",
		"wget --http-password EXAMPLEPASS http://192.0.2.1/",
		"wget --proxy-password EXAMPLEPASS http://192.0.2.1/",
		"gpg --passphrase EXAMPLEPASS -d x",
		"gpg --passphrase=EXAMPLEPASS -d x",
		"tool --db-password EXAMPLEPASS",
		"tool --dbpass EXAMPLEPASS",
		"DB_PASS_2=EXAMPLEPASS tool",
		"BORG_PASSPHRASE=EXAMPLEPASS borg list",
	} {
		t.Run(in, func(t *testing.T) {
			got := CommandLine(in)
			if strings.Contains(got, "EXAMPLEPASS") {
				t.Errorf("CommandLine leaked: %q", got)
			}
			if again := CommandLine(got); again != got {
				t.Errorf("second pass changed %q to %q", got, again)
			}
			if got := strings.Join(Args(strings.Fields(in)), " "); strings.Contains(got, "EXAMPLEPASS") {
				t.Errorf("Args leaked: %q", got)
			}
		})
	}
	for _, in := range []string{
		"tool --bypass=words", "tool --wafbypass=words", "tool --compass=north", "pg_dump --no-password shop",
		"ansible --ask-pass host", "gpg --passphrase-fd 0 -d x", "gpg --passphrase-file /root/k -d x",
		"gpg --passphrase-file=/root/k -d x", "tool --pass-through=on", "tool --version2 word",
	} {
		if got := CommandLine(in); got != in {
			t.Errorf("ordinary option masked: %q -> %q", in, got)
		}
		if got := strings.Join(Args(strings.Fields(in)), " "); got != in {
			t.Errorf("ordinary argument masked: %q -> %q", in, got)
		}
	}
}
