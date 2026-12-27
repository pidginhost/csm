package redact

import (
	"strings"
	"testing"
)

func TestCredentialsInCombinedArguments(t *testing.T) {
	for _, args := range [][]string{
		{"sh", "-c", "curl -H 'Authorization: Basic fixture' --token=value"},
		{"curl", "-uuser:fixture"},
		{"curl", "-u:fixture"},
		{"curl", "--user", ":fixture"},
		{"sshpass", "-p-fixture", "ssh"},
		{"curl", "-Uuser:fixture"},
		{"mysql", "-p-fixture"},
		{"env", "API_KEY=example&fixture", "tool"},
		{"curl", "-d", "x=1&api_key=https://example.test/fixture"},
		{"curl", "--url=https://user:fixture@example.test/?x=1&token=value"},
	} {
		for _, got := range []string{strings.Join(Args(args), " "), CommandLine(strings.Join(args, "\x00")), CommandLine(strings.Join(args, " "))} {
			if strings.Contains(got, "fixture") {
				t.Errorf("%s retained a credential", args[0])
			}
			if again := CommandLine(got); again != got {
				t.Errorf("%s changed on second redaction", args[0])
			}
		}
	}
}

func TestRedactionKeepsArgumentBoundaries(t *testing.T) {
	for _, input := range []string{
		`"0pAssword="0000 keep`,
		`curl -u 'user:fixture' --token=value keep`,
		`curl -d "password=fixture&mode=keep"`,
	} {
		got := CommandLine(input)
		if strings.Contains(got, "fixture") || !strings.Contains(got, "keep") || CommandLine(got) != got {
			t.Errorf("redaction lost a boundary in %q", input)
		}
	}
}

func TestRedactionKeepsNonsecretFormFields(t *testing.T) {
	args := []string{"curl", "-d", "password=fixture&mode=keep"}
	for _, got := range []string{strings.Join(Args(args), " "), CommandLine(strings.Join(args, "\x00"))} {
		if got != "curl -d password="+Token+"&mode=keep" {
			t.Error("redaction should retain only the public form field and masked password")
		}
	}
}
