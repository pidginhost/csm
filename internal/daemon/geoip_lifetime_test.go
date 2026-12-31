package daemon

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/geoip"
)

type publicationReader struct {
	geoip.InProcess
	onOpen  func(*os.File)
	batches int
	down    bool
}

func (r *publicationReader) Lookup(_ context.Context, city, _ *os.File, addrs []netip.Addr) ([]geoip.Info, error) {
	if len(addrs) == 0 {
		if r.onOpen != nil {
			r.onOpen(city)
		}
		return nil, nil
	}
	r.batches++
	if r.down {
		return nil, errors.New("worker unavailable")
	}
	infos := make([]geoip.Info, len(addrs))
	for i, a := range addrs {
		infos[i] = geoip.Info{IP: a.String(), ASN: 64512}
	}
	return infos, nil
}

func TestPublishGeoIPWithoutHoldingLockAndCloseOnStop(t *testing.T) {
	defer setGeoIPDB(getGeoIPDB())
	d := &Daemon{cfg: &config.Config{StatePath: "../../cmd/csm/testdata"}, stopCh: make(chan struct{})}
	var files []*os.File
	d.geoipReader = &publicationReader{onOpen: func(f *os.File) {
		files = append(files, f)
		if d.geoipMu.TryLock() {
			d.geoipMu.Unlock()
		} else {
			t.Error("publication holds geoipMu across a worker call")
		}
	}}
	d.publishGeoIP()
	db := getGeoIPDB()
	if db == nil || db != d.geoipDB {
		t.Fatal("first publication did not install the database")
	}
	defer db.Close()
	d.publishGeoIP()
	if getGeoIPDB() != db || len(files) != 4 {
		t.Fatalf("reload replaced the handle or missed an edition: opened %d files", len(files))
	}
	close(d.stopCh)
	d.publishGeoIP()
	if len(files) != 4 {
		t.Errorf("started a reload after shutdown, opened %d files", len(files))
	}
	d.stopParseWorkers()
	if getGeoIPDB() != nil || checks.CurrentASNLookup() != nil || d.geoipDB != nil {
		t.Error("shutdown left the database published")
	}
	for _, file := range files {
		if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("database remains open: %v", err)
		}
	}
}

func TestGeoIPFirstOpenDuringStop(t *testing.T) {
	defer setGeoIPDB(getGeoIPDB())
	setGeoIPDB(nil)
	d := &Daemon{cfg: &config.Config{StatePath: "../../cmd/csm/testdata"}, stopCh: make(chan struct{})}
	var files []*os.File
	d.geoipReader = &publicationReader{onOpen: func(f *os.File) {
		if len(files) == 0 {
			close(d.stopCh)
		}
		files = append(files, f)
	}}
	d.initGeoIP()
	defer d.geoipDB.Close()
	if getGeoIPDB() != nil || d.geoipDB != nil || len(files) == 0 {
		t.Error("shutdown did not discard a late open")
	}
	for _, file := range files {
		if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("late open kept a database: %v", err)
		}
	}
}

func TestQueuedGeoIPAnswersAreBatchedAndExpireEachTurn(t *testing.T) {
	defer config.SetActive(config.Active())
	defer setGeoIPDB(getGeoIPDB())
	defer checks.SetHTTPRewrite(checks.CurrentHTTPRewrite())
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteNone})
	setGeoIPDB(nil)
	cfg := publishTestConfig(t, "auto_response:\n  enabled: true\n  block_ips: true\nthresholds:\n  http_asn_crawl_reverse_proxy_asns: [64512]\n")
	ips := []string{"192.0.2.1", "192.0.2.2"}
	queued := make(map[string]admission.Evidence)
	for _, ip := range ips {
		queued[ip] = mintedRoot(t, observedBruteForce(ip))
	}
	r := &publicationReader{}
	db := geoip.Open(r, "../../cmd/csm/testdata/geoip")
	defer db.Close()
	setGeoIPDB(db)
	p := (&Daemon{cfg: cfg}).executionPolicy()
	for i, down := range []bool{false, true} {
		r.down = down
		if err := db.Reload(); err != nil {
			t.Fatal(err)
		}
		if err := p.Prepare(func() ([]string, error) { return ips, nil }); err != nil {
			t.Fatal(err)
		}
		for _, ip := range ips {
			target, err := admission.CanonicalAddress(ip, admission.Caps{IPv6: true})
			if err != nil {
				t.Fatal(err)
			}
			root := queued[ip]
			c := admission.Candidate{Key: admission.CandidateKey{Kind: admission.KindBlockIP, Target: target}, Entry: admission.EntryScan, Check: root.Check()}
			reads, wantReads := 0, 1
			if down {
				wantReads = 0
			}
			allowed := p.Allows(c, func() []admission.Evidence {
				reads++
				return []admission.Evidence{root}
			})
			if allowed != down || reads != wantReads {
				t.Errorf("worker down %v: allowed block of %s = %v, read roots %d times", down, ip, allowed, reads)
			}
		}
		if r.batches != i+1 {
			t.Errorf("after %d turns got %d worker calls", i+1, r.batches)
		}
	}
}
