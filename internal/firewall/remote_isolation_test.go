package firewall

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/remotedata"
)

func init() { remotedata.SetReader(remotedata.InProcess{}) }

type plainOnly struct {
	t    *testing.T
	body string
}

func (p plainOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if got := r.Header.Get("Accept-Encoding"); got != "identity" {
		p.t.Errorf("%s asked for encoding %q", r.URL, got)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(p.body)), Request: r}, nil
}

// No list is parsed in this process: without a worker the download is refused
// and the previous file stays.
func TestListsAreRefusedWithoutAWorker(t *testing.T) {
	remotedata.SetReader(nil)
	t.Cleanup(func() { remotedata.SetReader(remotedata.InProcess{}) })
	client := &http.Client{Transport: plainOnly{t, "173.245.48.0/20\n"}}
	if v4, v6, err := fetchCloudflareIPs(context.Background(), client); !errors.Is(err, remotedata.ErrNoReader) || v4 != nil || v6 != nil {
		t.Errorf("cloudflare = %v %v, %v", v4, v6, err)
	}
	file := filepath.Join(t.TempDir(), "US.cidr")
	const previous = "198.51.100.0/24\n"
	if err := os.WriteFile(file, []byte(previous), 0o600); err != nil {
		t.Fatal(err)
	}
	if downloadCIDRFile(client, "https://example.test/us.cidr", file) {
		t.Error("country list installed without a worker")
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != previous {
		t.Errorf("previous country file changed: %q, %v", got, err)
	}
}

// Only the ranges are installed, not whatever else the source sent.
func TestCountryFileHoldsOnlyRanges(t *testing.T) {
	file := filepath.Join(t.TempDir(), "US.cidr")
	client := &http.Client{Transport: plainOnly{t, "# notice\n203.0.113.0/24\n<b>x</b>\n" + strings.Repeat("y", 100_000) + "\n198.51.100.0/24"}}
	if !downloadCIDRFile(client, "https://example.test/us.cidr", file) {
		t.Fatal("country list refused")
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != "203.0.113.0/24\n198.51.100.0/24\n" {
		t.Errorf("installed %q, %v", got, err)
	}
}
