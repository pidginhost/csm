package eximlog

import "strings"

// RouterFailure reads the router and diagnostic after a deferred or failed
// delivery's log prefix. A quoted recipient can contain spaces and R= text.
func RouterFailure(text string) (router, diagnostic string) {
	marker, rest := nextField(text)
	if marker != "==" && marker != "**" {
		return "", ""
	}
	rest = strings.TrimLeft(rest, " \t")
	end := envelopeEnd(rest)
	if end == 0 || end == len(rest) {
		return "", ""
	}
	field, tail := nextField(rest[end:])
	router, ok := strings.CutPrefix(field, "R=")
	if !ok {
		return "", ""
	}
	return router, strings.TrimLeft(tail, " \t")
}
