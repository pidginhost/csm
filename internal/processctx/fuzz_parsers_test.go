package processctx

import (
	"strings"
	"testing"
)

func FuzzConsecutiveSecretFlags(f *testing.F) {
	flags := []string{"--password", "-API_KEY", "--Passwd", "-secret", "--token", "-apikey"}
	f.Add(uint8(0), uint8(4), "value")
	f.Add(uint8(1), uint8(2), "--name")
	f.Fuzz(func(t *testing.T, first, second uint8, value string) {
		if value == "" || strings.ContainsRune(value, 0) {
			return
		}
		args := []string{flags[int(first)%len(flags)], flags[int(second)%len(flags)], value}
		got := parseCmdline([]byte(strings.Join(args, "\x00")))
		if len(got) != 3 || got[1] != "<redacted>" || got[2] != "<redacted>" {
			t.Fatal("unmasked argument after a secret flag")
		}
	})
}
