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

func TestPasswordFlagSpelling(t *testing.T) {
	for _, flag := range []string{"--db_pass", "--dbpassword", "--password_1", "--password-2", "--ftp_password", "--PASS_PHRASE"} {
		args := []string{"tool", flag, "marker", "keep"}
		want := "tool " + flag + " " + Token + " keep"
		for _, got := range []string{strings.Join(Args(args), " "), CommandLine(strings.Join(args, "\x00")), CommandLine(strings.Join(args, " "))} {
			if got != want || CommandLine(got) != want {
				t.Errorf("%s: expected only the option value to be masked", flag)
			}
		}
	}
	for _, in := range []string{`tool "--password1" marker keep`, `tool --'dbpass'=marker keep`, `tool --pass"phrase" marker keep`} {
		got := CommandLine(in)
		if strings.Contains(got, "marker") || !strings.HasSuffix(got, " keep") || CommandLine(got) != got {
			t.Error("shell quoting changed password masking")
		}
	}
}

func TestPasswordFlagDoesNotExposeFollowingCredential(t *testing.T) {
	for _, args := range [][]string{
		{"tool", "--password1", "--token", "marker"},
		{"tool", "--dbpass", "--user", "u:marker"},
		{"tool", "--passphrase", "--password2", "marker"},
		{"curl", "--password1", "-H", "Authorization:", "Basic", "marker"},
		{"sshpass", "--password1", "-p", "marker", "ssh"},
	} {
		for _, got := range []string{strings.Join(Args(args), " "), CommandLine(strings.Join(args, "\x00")), CommandLine(strings.Join(args, " "))} {
			prefix := args[0] + " " + args[1] + " " + Token + " "
			if !strings.HasPrefix(got, prefix) || strings.Contains(got, "marker") || CommandLine(got) != got {
				t.Errorf("%s: expected both possible credentials masked consistently", args[0])
			}
		}
	}
}
