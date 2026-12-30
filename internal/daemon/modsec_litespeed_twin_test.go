package daemon

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/store"
)

func nativeMatch(second int, connection string) string {
	return fmt.Sprintf("2000-01-01 10:00:%02d.100000 [NOTICE] [1000] [T1] [%s#APVH_example.com] [MODSEC] mod_security rule [id \"9900008\"] at [/rules.conf:10] triggered!", second, connection)
}

func apacheMatch(second int, client, action string) string {
	return fmt.Sprintf("[Sat Jan 01 10:00:%02d.100010 2000] [error] [client %s] ModSecurity: %s. [id \"9900008\"] [msg \"Test match\"] [hostname \"example.com\"] [uri \"/x\"]", second, client, action)
}

func TestLiteSpeedNativeTwinCountsOnce(t *testing.T) {
	resetModSecState()
	t.Cleanup(resetModSecState)
	installModSecRegistryForTest(t, map[int]string{9900008: "deny"})
	w, path, ch := observingWatcher(t, checkpolicy.ProducerModSecLog)
	w.handler = parseModSecLogLineDeduped
	const ip = "203.0.113.90"
	withGlobalStore(t, func(db *store.DB) {
		for i, connection := range []string{ip + ":51081-4", ip + ":51082", ip + ":51083", "192.0.2.1:51084:HTTP2-1>" + ip} {
			action := "Access denied with code 403"
			if i == 0 {
				action = "Warning"
			}
			native := nativeMatch(i, connection)
			if i == 2 {
				native = strings.Replace(native, "example.com]", "example.com:443]", 1)
			}
			apache := apacheMatch(i, ip, action)
			appendLog(t, path, native+"\n")
			w.readNewLines()
			appendLog(t, path, apache+"\n")
			w.readNewLines()
			got := drainObservedFindings(ch)
			var want string
			switch i {
			case 0:
				want = "modsec_warning_realtime"
			case 3:
				want = "modsec_csm_block_escalation"
			}
			if want == "" {
				if len(got) != 0 {
					t.Fatalf("pair %d: unexpected findings %+v", i, got)
				}
			} else if len(got) != 1 || got[0].Check != want || got[0].Domain != "example.com" || got[0].SourceIP != ip ||
				got[0].Observation.Cursor != recordRef(t, path, w.offset-int64(len(apache)+1), apache).Cursor {
				t.Fatalf("pair %d: want %s from Apache record, got %+v", i, want, got)
			}
			if hits := db.GetModSecRuleHits()[9900008].Hits; hits != i+1 {
				t.Fatalf("after pair %d: rule hits = %d, want %d", i, hits, i+1)
			}
		}
	})
}

func TestLiteSpeedNativeLinesSurviveUnrelatedApacheRecords(t *testing.T) {
	resetModSecState()
	t.Cleanup(resetModSecState)
	installModSecRegistryForTest(t, map[int]string{9900008: "deny"})
	w, path, ch := observingWatcher(t, checkpolicy.ProducerModSecLog)
	w.handler = parseModSecLogLineDeduped
	const ip = "203.0.113.91"
	// An unrelated Apache record can appear before or after a native record.
	apache := apacheMatch(0, "192.0.2.1", "Warning")
	appendLog(t, path, apache+"\n")
	w.readNewLines()
	drainObservedFindings(ch)
	native := nativeMatch(1, ip+":51081-4")
	offset := w.offset
	appendLog(t, path, native+"\n"+apacheMatch(1, "192.0.2.2", "Warning")+"\n")
	w.readNewLines()
	w.readNewLines()
	got := drainObservedFindings(ch)
	if len(got) != 2 {
		t.Fatalf("want two independent matches, got %+v", got)
	}
	for _, f := range got {
		if f.SourceIP == ip && f.Check == "modsec_block_realtime" && sameRef(f.Observation, recordRef(t, path, offset, native)) {
			return
		}
	}
	t.Fatalf("missing native block with its original observation: %+v", got)
}

func TestLiteSpeedPairsConsumeOneMatchingNotice(t *testing.T) {
	const ip = "203.0.113.90"
	native := nativeMatch(0, ip+":5000-1")
	apache := apacheMatch(0, ip, "Warning")
	for _, tc := range []struct {
		name, records string
		wantHits      int
	}{
		{"interleaved", native + "\n" + native + "\n" + apache + "\n" + apache, 2},
		{"one_unpaired", native + "\n" + native + "\n" + apache, 2},
		{"later_request", native + "\n" + apacheMatch(1, ip, "Warning"), 2},
		{"delayed_twin", native + "\n" + strings.Replace(apache, ".100010 ", ".150000 ", 1), 1},
		{"different_rule", native + "\n" + strings.Replace(apache, "9900008", "9900009", 1), 2},
		{"module_notice", native + "\n" + strings.Replace(apache, "Warning.", "Status.", 1), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetModSecState()
			t.Cleanup(resetModSecState)
			w, path, _ := observingWatcher(t, checkpolicy.ProducerModSecLog)
			w.handler = parseModSecLogLineDeduped
			withGlobalStore(t, func(db *store.DB) {
				appendLog(t, path, tc.records+"\n")
				w.readNewLines()
				w.readNewLines()
				stats := db.GetModSecRuleHits()
				if hits := stats[9900008].Hits + stats[9900009].Hits; hits != tc.wantHits {
					t.Fatalf("rule hits = %d, want %d", hits, tc.wantHits)
				}
			})
		})
	}
}

func TestLiteSpeedShutdownFinishesPendingPair(t *testing.T) {
	resetModSecState()
	t.Cleanup(resetModSecState)
	installModSecRegistryForTest(t, map[int]string{9900008: "deny"})
	w, path, ch := observingWatcher(t, checkpolicy.ProducerModSecLog)
	w.handler = parseModSecLogLineDeduped
	appendLog(t, path, nativeMatch(0, "203.0.113.90:51081-4")+"\n")
	w.readNewLines()
	appendLog(t, path, apacheMatch(0, "203.0.113.90", "Warning")+"\n")
	stop := make(chan struct{})
	close(stop)
	w.Run(stop)
	if got := drainObservedFindings(ch); len(got) != 1 || got[0].Check != "modsec_warning_realtime" || got[0].Domain != "example.com" {
		t.Fatalf("shutdown must process the available Apache record: %+v", got)
	}
}

func TestLiteSpeedNativeLinesStandAloneWithoutApacheFormat(t *testing.T) {
	resetModSecState()
	t.Cleanup(resetModSecState)
	installModSecRegistryForTest(t, map[int]string{9900008: "deny"})
	w, path, ch := observingWatcher(t, checkpolicy.ProducerModSecLog)
	w.handler = parseModSecLogLineDeduped
	const ip = "203.0.113.91"
	native := nativeMatch(0, ip+":5000-1")
	withGlobalStore(t, func(db *store.DB) {
		// A native-only burst must retain its oldest evidence even when
		// more notices arrive than the watcher can hold at once.
		const count = 100
		appendLog(t, path, strings.Repeat(native+"\n", count))
		w.readNewLines()
		w.readNewLines()
		if hits := db.GetModSecRuleHits()[9900008].Hits; hits != count {
			t.Fatalf("native hits = %d, want %d", hits, count)
		}
		got := drainObservedFindings(ch)
		if len(got) != 2 || got[0].Check != "modsec_block_realtime" ||
			got[1].Check != "modsec_csm_block_escalation" || got[0].SourceIP != ip || got[1].SourceIP != ip {
			t.Fatalf("native burst findings = %+v", got)
		}
		if !sameRef(got[0].Observation, recordRef(t, path, 0, native)) ||
			!sameRef(got[1].Observation, recordRef(t, path, int64(2*(len(native)+1)), native)) {
			t.Fatal("expected the original first block and the third block that escalated")
		}
	})
}

func TestLiteSpeedNoticesDoNotPairAcrossRotation(t *testing.T) {
	resetModSecState()
	t.Cleanup(resetModSecState)
	w, path, _ := observingWatcher(t, checkpolicy.ProducerModSecLog)
	w.handler = parseModSecLogLineDeduped
	const ip = "192.0.2.10"
	withGlobalStore(t, func(db *store.DB) {
		appendLog(t, path, nativeMatch(0, ip+":5000-1")+"\n")
		w.readNewLines()
		if err := os.Rename(path, path+".1"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(apacheMatch(0, ip, "Warning")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		w.reopen()
		w.readNewLines()
		if hits := db.GetModSecRuleHits()[9900008].Hits; hits != 2 {
			t.Fatalf("hits across distinct log files = %d, want 2", hits)
		}
	})
}

func TestLiteSpeedFilteredCopyKeepsUnattributedNotice(t *testing.T) {
	resetModSecState()
	t.Cleanup(resetModSecState)
	w, path, ch := observingWatcher(t, checkpolicy.ProducerModSecLog)
	w.handler = parseModSecLogLineDeduped
	w.cfg.InfraIPs = []string{"192.0.2.1/32"}
	native := nativeMatch(0, "203.0.113.1:5000:HTTP2-1>192.0.2.1")
	appendLog(t, path, native+"\n"+apacheMatch(0, "192.0.2.1", "Warning")+"\n")
	w.readNewLines()
	w.readNewLines()
	got := drainObservedFindings(ch)
	if len(got) != 1 || got[0].SourceIP != "" || !sameRef(got[0].Observation, recordRef(t, path, 0, native)) {
		t.Fatalf("expected the native notice when the Apache record is filtered: %+v", got)
	}
}
