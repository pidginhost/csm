package webmfa

import (
	"regexp"
	"strings"
)

var plainName = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// CLIName formats one configured credential name for a shell command.
func CLIName(name string) string {
	arg := name
	if !plainName.MatchString(name) {
		arg = "'" + strings.ReplaceAll(name, "'", `'\''`) + "'"
	}
	if strings.HasPrefix(name, "-") {
		return "-- " + arg
	}
	return arg
}
