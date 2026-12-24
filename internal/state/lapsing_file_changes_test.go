package state

import (
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

// A dismissed change that is undone and made again is a new change.
func TestDismissalOfAFileChangeLapses(t *testing.T) {
	for _, check := range []string{"crond_change", "crontab_change", "sensitive_file_modified", "sshd_config_change"} {
		f := alert.Finding{Check: check, DedupKey: "content=a"}
		if (&Entry{IsBaseline: true}).permanent(f.Key()) {
			t.Errorf("%s: a dismissal hides the same content for good", check)
		}
	}
}
