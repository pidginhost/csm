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

// DeliveryFailure reads the text after the log prefix of a failed ("**")
// delivery. sender is the envelope sender Exim logged in F=, "<>" for a
// bounce, or "" when the line does not name one: the bracketed address after
// the recipient is the address it was redirected from. Quoted addresses are
// skipped whole, and nothing after the router's name can supply a sender.
// The reason starts after a colon of its own or one that ends a field from
// the router's name on; an address before it can hold a colon.
func DeliveryFailure(text string) (sender, reason string, ok bool) {
	marker, rest := nextField(text)
	if marker != "**" {
		return "", "", false
	}
	inAddresses := true
	for {
		// Trim everything envelopeEnd stops at, or the loop never advances.
		rest = strings.TrimLeft(rest, " \t\r\n")
		if rest == "" {
			return "", "", false
		}
		end := envelopeEnd(rest)
		field := rest[:end]
		rest = rest[end:]
		if strings.HasPrefix(field, "R=") {
			inAddresses = false
		}
		switch {
		case field == ":", !inAddresses && strings.HasSuffix(field, ":"):
			return sender, strings.TrimSpace(rest), true
		case inAddresses && sender == "" && strings.HasPrefix(field, "F=<") && strings.HasSuffix(field, ">"):
			if sender = field[len("F=<") : len(field)-1]; sender == "" {
				sender = "<>"
			}
		}
	}
}
