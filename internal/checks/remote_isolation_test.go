package checks

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/threatintel"
)

func init() { remotedata.SetReader(remotedata.InProcess{}) }

func plainOnly(t *testing.T, body string) *http.Client {
	return newHandlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Encoding"); got != "identity" {
			t.Errorf("%s asked for encoding %q", r.URL, got)
		}
		_, _ = w.Write([]byte(body))
	}))
}

// No feed or reputation reply is parsed in this process: without a worker
// both are refused.
func TestThreatRepliesAreRefusedWithoutAWorker(t *testing.T) {
	remotedata.SetReader(nil)
	t.Cleanup(func() { remotedata.SetReader(remotedata.InProcess{}) })
	if ips, nets, err := downloadFeed(plainOnly(t, "192.0.2.7\n198.51.100.0/24\n"), localHTTPTestURL); !errors.Is(err, remotedata.ErrNoReader) || ips != nil || nets != nil {
		t.Errorf("feed = %v %v, %v", ips, nets, err)
	}
	score, category, err := queryAbuseIPDB(plainOnly(t, `{"data":{"abuseConfidenceScore":90}}`), "192.0.2.1", "test", nil)
	if !errors.Is(err, remotedata.ErrNoReader) || score != 0 || category != "" {
		t.Errorf("abuseipdb = %d %q, %v", score, category, err)
	}
}

// A feed whose worker is gone keeps the data it has.
func TestUpdateFeedsWithoutAWorkerKeepsData(t *testing.T) {
	setTestThreatFeeds(t)
	withDefaultHTTPTransport(t, &fakeFeedHandler{body: map[string]string{"/a": "203.0.113.10\n", "/b": "203.0.113.20\n"}})
	db := newTestThreatDB(t)
	if err := db.UpdateFeeds(); err != nil {
		t.Fatal(err)
	}
	rewound := rewindFeedUpdateWindow(db)
	cache := filepath.Join(db.dbPath, "feed-a.txt")
	before, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	remotedata.SetReader(nil)
	t.Cleanup(func() { remotedata.SetReader(remotedata.InProcess{}) })
	if err := db.UpdateFeeds(); err == nil {
		t.Error("update succeeded without a worker")
	}
	if _, ok := db.Lookup("203.0.113.10"); !ok || !db.lastUpdate.Equal(rewound) {
		t.Errorf("loaded data lost, or the next cycle will not retry (last update %v)", db.lastUpdate)
	}
	if after, err := os.ReadFile(cache); err != nil || string(after) != string(before) {
		t.Errorf("cache changed to %q, %v", after, err)
	}
}

type deadlineReader struct {
	remotedata.Reader
	seen func()
}

func (r deadlineReader) Read(ctx context.Context, req remotedata.Request, body io.Reader, accept func([]byte) error) error {
	r.seen()
	return r.Reader.Read(ctx, req, body, accept)
}

// The HTTP timeout does not cover starting a worker, so the queue must not
// call a query stuck while its reply is being parsed.
func TestReputationQueueAllowsForTheWorker(t *testing.T) {
	q := newReputationQueue()
	work := q.begin(&reputationQueryBatch{})
	work.start(time.Millisecond)
	remotedata.SetReader(deadlineReader{remotedata.InProcess{}, func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		if left := time.Until(work.deadline); left < 50*time.Second {
			t.Errorf("deadline is %v away while the worker parses", left)
		}
	}})
	t.Cleanup(func() { remotedata.SetReader(remotedata.InProcess{}) })
	if _, _, err := queryAbuseIPDB(plainOnly(t, `{"data":{}}`), "192.0.2.1", "test", work); err != nil {
		t.Fatal(err)
	}
}

// Supplemental sources share one deadline, which has to cover the worker of
// each source as well as its HTTP exchange.
func TestSupplementalQueueAllowsForTheWorkers(t *testing.T) {
	cfg := &config.Config{}
	cfg.Reputation.Rspamd.Enabled = true
	cfg.Reputation.Upstream.Enabled = true
	cfg.Reputation.Upstream.TimeoutSec = 5
	q := newReputationQueue()
	work := q.begin(&reputationQueryBatch{})
	agg := threatintel.NewAggregator()
	var left time.Duration
	agg.Register(sourceFunc(func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		left = time.Until(work.deadline)
	}))
	supplementalResultThreatScore(context.Background(), cfg, agg, "192.0.2.1", work)
	if left < 2*time.Minute {
		t.Errorf("deadline is %v away for two sources that parse in workers", left)
	}
}

type sourceFunc func()

func (sourceFunc) Name() string { return "test" }

func (f sourceFunc) Score(context.Context, string) (int, error) {
	f()
	return 0, nil
}
