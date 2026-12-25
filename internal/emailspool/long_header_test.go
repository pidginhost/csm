package emailspool

import (
	"bufio"
	"errors"
	"strings"
	"testing"
)

// Exim accepts a header line as long as the whole header limit, so one long
// line must not hide the script header after it.
func TestLongHeaderLineDoesNotHideTheMessage(t *testing.T) {
	const script = "site.example/x.php for 192.0.2.7"
	long := "1048000  X-Pad: " + strings.Repeat("a", 1_048_000) + "\n"
	h, err := parseFolded(t, long+"045  X-PHP-Script: "+script+"\n")
	if err != nil || h.XPHPScript != script || h.Incomplete {
		t.Errorf("script %q, incomplete %v, err = %v", h.XPHPScript, h.Incomplete, err)
	}
	if _, err := parseFolded(t, "2000000  X-Pad: "+strings.Repeat("a", 2_000_000)+"\n"); !errors.Is(err, bufio.ErrTooLong) {
		t.Errorf("a line no Exim accepts: %v", err)
	}
}
