package wpcheck

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type heldTransport struct {
	active, peak, total atomic.Int32
	release             chan struct{}
}

func (h *heldTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	h.total.Add(1)
	now := h.active.Add(1)
	for peak := h.peak.Load(); now > peak && !h.peak.CompareAndSwap(peak, now); peak = h.peak.Load() {
	}
	<-h.release
	h.active.Add(-1)
	return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

// Each download is held in memory, and an account names as many plugin
// releases as it likes. All of them are still fetched.
func TestPluginDownloadsShareAFewSlots(t *testing.T) {
	held := &heldTransport{release: make(chan struct{})}
	previous := httpClient
	httpClient = &http.Client{Transport: held}
	t.Cleanup(func() { httpClient = previous })

	const releases = 40
	c := NewCache(t.TempDir())
	for i := range releases {
		c.startBackgroundPluginFetch("kit", "1."+strconv.Itoa(i))
	}
	time.Sleep(200 * time.Millisecond)
	close(held.release)
	for deadline := time.Now().Add(10 * time.Second); held.total.Load() < releases && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if held.total.Load() != releases || held.peak.Load() > maxPluginDownloads {
		t.Errorf("%d downloads, at most %d at once", held.total.Load(), held.peak.Load())
	}
	for i := range releases {
		waitForNotFetching(t, c, pluginKey("kit", "1."+strconv.Itoa(i)))
	}
}

func TestPluginDownloadWaitStopsWithCache(t *testing.T) {
	held := &heldTransport{release: make(chan struct{})}
	previous := httpClient
	httpClient = &http.Client{Transport: held}
	t.Cleanup(func() { httpClient = previous })
	c := NewCache(t.TempDir())
	stop := make(chan struct{})
	c.SetStopCh(stop)
	for i := range maxPluginDownloads {
		c.startBackgroundPluginFetch("kit", strconv.Itoa(i))
	}
	defer func() {
		close(held.release)
		for i := range maxPluginDownloads {
			waitForNotFetching(t, c, pluginKey("kit", strconv.Itoa(i)))
		}
		waitForNotFetching(t, c, pluginKey("kit", "waiting"))
		if got := held.total.Load(); got != maxPluginDownloads {
			t.Errorf("started %d downloads, want %d", got, maxPluginDownloads)
		}
	}()
	for deadline := time.Now().Add(2 * time.Second); held.active.Load() < maxPluginDownloads; {
		if time.Now().After(deadline) {
			t.Fatal("slots did not fill")
		}
		time.Sleep(time.Millisecond)
	}
	c.startBackgroundPluginFetch("kit", "waiting")
	time.Sleep(50 * time.Millisecond)
	close(stop)
	waitForNotFetching(t, c, pluginKey("kit", "waiting"))
}
