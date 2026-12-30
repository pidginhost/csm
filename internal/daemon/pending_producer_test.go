package daemon

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/incident"
)

func TestPendingProducerWithoutPosition(t *testing.T) {
	d := newTestDaemon(t)
	now := time.Now()
	d.knownCustomers = newKnownCustomers(func() time.Time { return now })
	for _, tc := range []struct {
		ip        string
		ftp, mail admission.ProducerID
		trusted   bool
		cause     admission.Cause
	}{
		{"192.0.2.1", checkpolicy.ProducerFTPScan, checkpolicy.ProducerMailLog, false, admission.CauseWritableLog},
		{"192.0.2.2", checkpolicy.ProducerFTPJournal, checkpolicy.ProducerMailJournal, true, admission.CauseNoObservation},
	} {
		t.Run(string(tc.ftp), func(t *testing.T) {
			finding := func(check string, producer admission.ProducerID) alert.Finding {
				return alert.Finding{
					Check: check, Severity: alert.Critical, SourceIP: tc.ip, Timestamp: now,
					Attribution: admission.AttributionPeer,
					Observation: alert.Observation{Producer: string(producer), Stream: "s", Cursor: "1",
						ObservedAt: now.In(time.FixedZone("", 24*60*60))},
				}
			}
			if err := d.store.AppendPendingFindings([]alert.Finding{
				finding("ftp_login", tc.ftp), finding("ftp_bruteforce", tc.ftp), finding("mail_bruteforce", tc.mail),
			}); err != nil {
				t.Fatal(err)
			}
			got, err := d.store.TakePendingFindings()
			if err != nil || len(got) != 3 {
				t.Fatalf("replayed %d findings, error %v", len(got), err)
			}
			d.noteFTPCustomers(got)
			if _, known := d.knownCustomers.Lookup(tc.ip); known != tc.trusted {
				t.Errorf("known customer = %v, want %v", known, tc.trusted)
			}
			db := attackdb.NewForTest(nil)
			db.RecordFinding(got[1])
			if recorded := db.LookupIP(tc.ip) != nil; recorded != tc.trusted {
				t.Errorf("recorded FTP attack = %v, want %v", recorded, tc.trusted)
			}
			if _, _, err = checks.AdmissionEvidence(got[2]); admission.CauseOf(err) != tc.cause {
				t.Errorf("admission returned %v, want %v", err, tc.cause)
			}
			c := incident.NewCorrelator(incident.CorrelatorConfig{
				OpenThreshold: 1, AddressEvidence: checkpolicy.AddressEvidence, UnverifiedAddress: checkpolicy.UnverifiedAddress,
			})
			id, _, err := c.OnFinding(got[2])
			inc, ok := c.Get(id)
			if err != nil || !ok || inc.RemoteIPEvidence != tc.trusted {
				t.Errorf("incident found = %v, error %v, address evidence = %v, want %v", ok, err, inc.RemoteIPEvidence, tc.trusted)
			}
		})
	}
}
