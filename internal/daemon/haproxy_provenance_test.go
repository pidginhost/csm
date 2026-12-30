package daemon

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/reporting"
)

func TestHAProxyAddressConsumers(t *testing.T) {
	const ip = "198.51.100.20"
	cfg := &config.Config{}
	d := New(cfg, nil, nil, "")
	store := centralStoreWith(t, []reporting.ScoredEntry{
		{IP: ip, Score: 95, Classes: []reporting.Class{reporting.ClassBruteforce}, LastSeen: time.Unix(1_700_000_000, 0).UTC()},
	})
	for _, producer := range []string{string(checkpolicy.ProducerHAProxyJournal), string(checkpolicy.ProducerHAProxyRewritten)} {
		direct := producer == string(checkpolicy.ProducerHAProxyJournal)
		f := alert.Finding{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: ip, Observation: alert.Observation{Producer: producer}}
		for _, policy := range []reporting.Action{reporting.ActionChallenge, reporting.ActionBlockIfLocalCorroborated} {
			if _, ok := d.planCentralAction(store, policy, 80, func(string) bool { return false }, f); ok != direct {
				t.Errorf("%s central %v planned = %v", producer, policy, ok)
			}
		}
		if got := incident.KeyFor(f).RemoteIP; (got == ip) != direct || (!direct && got != "") {
			t.Errorf("%s incident address = %q", producer, got)
		}
		for _, blocked := range []bool{false, true} {
			if checks.IPResponseAnswersFinding(cfg, f, blocked) != direct {
				t.Errorf("%s incorrect notification class for blocked=%v", producer, blocked)
			}
		}
	}
}

func TestAccessLogReadableMatchesParser(t *testing.T) {
	for line, want := range map[string]bool{
		"192.0.2.1 - - [time]\t\"GET / HTTP/1.1\"":     true,
		`2001:db8::1%zone - - [time] "GET / HTTP/1.1"`: false,
		`192.0.2.1 - - [time] "-" 400 0`:               false,
	} {
		if got := AccessLogLineReadable(line); got != want {
			t.Errorf("%q readable = %v", line, got)
		}
	}
}
