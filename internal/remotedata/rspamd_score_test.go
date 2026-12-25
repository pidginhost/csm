package remotedata

import (
	"testing"
	"time"
)

func TestScoreRspamdHistory_TreatsTempfailRowsAsNeutral(t *testing.T) {
	const ip = "192.0.2.44"
	now := time.Unix(1_700_000_000, 0)
	rows := []rspamdHistoryRow{
		{IP: ip, Action: "greylist"},
		{IP: ip, Action: "soft reject"},
		{IP: ip, Action: "soft reject"},
		{IP: ip, Action: "reject"},
		{IP: ip, Action: "reject"},
	}

	got := scoreRspamdHistory(rows, ip, now)
	if got != 50 {
		t.Fatalf("score = %d, want 50", got)
	}
}

func TestScoreRspamdHistory_CountsStandardSpamActions(t *testing.T) {
	const ip = "192.0.2.45"
	now := time.Unix(1_700_000_000, 0)
	for _, action := range []string{"discard", "quarantine", "spam"} {
		t.Run(action, func(t *testing.T) {
			got := scoreRspamdHistory([]rspamdHistoryRow{
				{IP: ip, Action: action},
				{IP: ip, Action: action},
			}, ip, now)
			if got != 50 {
				t.Fatalf("score = %d, want 50", got)
			}
		})
	}
}

func TestScoreRspamdHistory_CleanRowsDiluteSpam(t *testing.T) {
	const ip = "192.0.2.46"
	now := time.Unix(1_700_000_000, 0)
	rows := []rspamdHistoryRow{
		{IP: ip, Action: "clean"},
		{IP: ip, Action: "no action"},
		{IP: ip, Action: "reject"},
	}

	got := scoreRspamdHistory(rows, ip, now)
	if got != 20 {
		t.Fatalf("score = %d, want 20", got)
	}
}
