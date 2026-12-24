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
	if err != nil || h.Subject != "start"+strings.Repeat(" ab", 300_000) || h.From != "a@site.example" || h.XMailer != "last" || h.Incomplete {
		t.Errorf("From %q, subject of %d bytes, X-Mailer %q, err = %v", h.From, len(h.Subject), h.XMailer, err)
	}
	h, err = parseFolded(t, spool+strings.Repeat(" ab\n", 400_000)+"010  X-Mailer: last\n")
	if err != nil || !h.Incomplete || h.Subject != "start"+strings.Repeat(" ab", (maxFoldedHeaderBytes-len("start"))/3) || h.XMailer != "last" {
		t.Errorf("incomplete %v, subject of %d bytes, X-Mailer %q, err = %v", h.Incomplete, len(h.Subject), h.XMailer, err)
	}
}

// The address of a sender follows the display name, which can be of any length.
func TestLongFoldedSenderKeepsItsAddress(t *testing.T) {
	h, err := parseFolded(t, "010F From: \"a\n"+strings.Repeat(" "+strings.Repeat("a", 900)+"\n", 50)+" b\" <spoofed@other.example>\n")
	if err != nil || !strings.HasSuffix(h.From, " b\" <spoofed@other.example>") {
		t.Errorf("From of %d bytes, err = %v", len(h.From), err)
	}
}

func TestSpoolWholeFileLimit(t *testing.T) {
	const ceiling = MaxSpoolFileBytes
	preamble := "id-H\nalice 100 100\n\n"
	line := "010  Other: " + strings.Repeat("a", 1000) + "\n"
	for _, extra := range []int{0, 1} {
		n := ceiling + extra - len(preamble)
		body := preamble + strings.Repeat(line, n/len(line)) + strings.Repeat(" ", n%len(line))
		_, err := ParseHeadersReader(strings.NewReader(body))
		if extra == 0 && err != nil || extra > 0 && !errors.Is(err, bufio.ErrTooLong) {
			t.Errorf("extra %d: %v", extra, err)
		}
	}
}

func TestSpoolEnvelopeLineLimits(t *testing.T) {
	for _, prefix := range []string{"", "id-H\n"} {
		_, err := ParseHeadersReader(strings.NewReader(prefix + strings.Repeat("x", MaxSpoolHeaderBytes) + "\n"))
		if !errors.Is(err, bufio.ErrTooLong) {
			t.Errorf("prefix %q: lost line limit: %v", prefix, err)
		}
	}
}

func TestFoldedHeaderExactLimit(t *testing.T) {
	line := " " + strings.Repeat("x", 1023) + "\n"
	full := "010  Subject: " + strings.Repeat("x", 1024) + "\n" + strings.Repeat(line, 1023)
	for _, extra := range []string{"", " y\n"} {
		h, err := parseFolded(t, full+extra+"010  X-Mailer: last\n")
		if err != nil || len(h.Subject) != 1<<20 || h.Incomplete != (extra != "") || h.XMailer != "last" {
			t.Fatalf("extra %q: length %d, incomplete %v, mailer %q, err=%v", extra, len(h.Subject), h.Incomplete, h.XMailer, err)
		}
	}
}
