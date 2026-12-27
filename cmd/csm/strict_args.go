package main

import (
	"fmt"
	"slices"
	"strings"
)

// strictArgs splits args into words and the given flags, and refuses any other
// "--" argument: on a command that changes data, a mistyped --preview must not
// run the change. The global config options are accepted and skipped.
func strictArgs(args []string, flags ...string) (words []string, set map[string]bool, err error) {
	set = map[string]bool{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case slices.Contains(flags, arg):
			set[arg] = true
		case arg == "--config" || arg == "--config-dir":
			i++
			if i >= len(args) || strings.HasPrefix(args[i], "--") {
				return nil, nil, fmt.Errorf("%s requires a path", arg)
			}
		case strings.HasPrefix(arg, "--config=") || strings.HasPrefix(arg, "--config-dir="):
		case strings.HasPrefix(arg, "--"):
			return nil, nil, fmt.Errorf("unknown option: %s", arg)
		default:
			words = append(words, arg)
		}
	}
	return words, set, nil
}
