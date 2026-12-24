package emailspool

import (
	"strings"
	"testing"
	"time"
)

func TestFoldedHeaderIsBounded(t *testing.T) {
	spool := "1abc-DEF-01-H\nalice 1001 1001\n<a@site.example>\n\n010T From: a@site.example\n010  Subject: start\n" +
		strings.Repeat(" ab\n", 500000) + "010  X-Mailer: last\n"
	done := make(chan struct{})
	go func() {
		defer close(done)
		h, err := ParseHeadersReader(strings.NewReader(spool))
		if err != nil {
			t.Error(err)
			return
		}
		if !strings.HasPrefix(h.Subject, "start ab ab") || len(h.Subject) > MaxSpoolHeaderBytes+3 {
			t.Errorf("subject of %d bytes", len(h.Subject))
		}
		if h.From != "a@site.example" || h.XMailer != "last" {
			t.Errorf("From %q, X-Mailer %q", h.From, h.XMailer)
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("still parsing after 20 seconds")
	}
}
