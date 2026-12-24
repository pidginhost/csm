package emailspool

import (
	"bufio"
	"errors"
	"strings"
	"testing"
	"time"
)

func parseFolded(t *testing.T, header string) (Headers, error) {
	t.Helper()
	type result struct {
		headers Headers
		err     error
	}
	done := make(chan result, 1)
	go func() {
		h, err := ParseHeadersReader(strings.NewReader("1abc-DEF-01-H\nalice 1001 1001\n<a@site.example>\n\n" + header))
		done <- result{h, err}
	}()
	select {
	case r := <-done:
		return r.headers, r.err
	case <-time.After(20 * time.Second):
		t.Fatal("still parsing after 20 seconds")
		return Headers{}, nil
	}
}

func TestFoldedHeaderIsBounded(t *testing.T) {
	const spool = "010T From: a@site.example\n010  Subject: start\n"
	h, err := parseFolded(t, spool+strings.Repeat(" ab\n", 300_000)+"010  X-Mailer: last\n")
	if err != nil || h.Subject != "start"+strings.Repeat(" ab", 300_000) || h.From != "a@site.example" || h.XMailer != "last" {
		t.Errorf("From %q, subject of %d bytes, X-Mailer %q, err = %v", h.From, len(h.Subject), h.XMailer, err)
	}
	if h, err = parseFolded(t, spool+strings.Repeat(" ab\n", 400_000)); !errors.Is(err, bufio.ErrTooLong) || h.From != "" {
		t.Errorf("From %q, err = %v", h.From, err)
	}
}

// The address of a sender follows the display name, which can be of any length.
func TestLongFoldedSenderKeepsItsAddress(t *testing.T) {
	h, err := parseFolded(t, "010F From: \"a\n"+strings.Repeat(" "+strings.Repeat("a", 900)+"\n", 50)+" b\" <spoofed@other.example>\n")
	if err != nil || !strings.HasSuffix(h.From, " b\" <spoofed@other.example>") {
		t.Errorf("From of %d bytes, err = %v", len(h.From), err)
	}
}
