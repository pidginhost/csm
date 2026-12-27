package checks

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func upstreamTestConfig(t *testing.T, status int) (*config.Config, *atomic.Int64) {
	t.Helper()
	resetReputationUpstream()
	t.Cleanup(resetReputationUpstream)
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"ip":%q,"score":10}`, r.URL.Query().Get("ip"))
	}))
	t.Cleanup(srv.Close)
	cfg := &config.Config{}
	cfg.Reputation.Upstream.Enabled = true
	cfg.Reputation.Upstream.URL = srv.URL
	cfg.Reputation.Upstream.CacheTTLMin = 60
	return cfg, &requests
}

func TestUpstreamCacheOutlivesTheCycle(t *testing.T) {
	cfg, requests := upstreamTestConfig(t, http.StatusOK)
	for range 3 {
		supplementalThreatScore(t.Context(), newSupplementalThreatAggregator(cfg), "192.0.2.7")
	}
	if n := requests.Load(); n != 1 {
		t.Fatalf("%d requests for one address in three cycles, want 1", n)
	}

	changed := *cfg
	changed.Reputation.Upstream.Token = "dummy-token"
	supplementalThreatScore(t.Context(), newSupplementalThreatAggregator(&changed), "192.0.2.7")
	if n := requests.Load(); n != 2 {
		t.Fatalf("%d requests after a settings change, want 2", n)
	}

	newSupplementalThreatAggregator(&config.Config{})
	supplementalThreatScore(t.Context(), newSupplementalThreatAggregator(&changed), "192.0.2.7")
	if n := requests.Load(); n != 3 {
		t.Fatalf("%d requests after upstream was off for a cycle, want 3", n)
	}
}

func TestUpstreamBreakerOutlivesTheCycle(t *testing.T) {
	cfg, requests := upstreamTestConfig(t, http.StatusInternalServerError)
	for cycle := range 3 {
		agg := newSupplementalThreatAggregator(cfg)
		for i := range 10 {
			supplementalThreatScore(t.Context(), agg, fmt.Sprintf("192.0.2.%d", 10*(cycle+1)+i))
		}
	}
	if n := requests.Load(); n != 5 {
		t.Fatalf("%d requests to a failing upstream in three cycles, want 5", n)
	}
}
