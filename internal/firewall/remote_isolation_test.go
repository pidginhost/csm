package firewall

import (
	"context"
	"errors"
	"io"
	"net/http"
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

// No list is parsed in this process: without a worker the download is refused.
func TestListsAreRefusedWithoutAWorker(t *testing.T) {
	remotedata.SetReader(nil)
	t.Cleanup(func() { remotedata.SetReader(remotedata.InProcess{}) })
	client := &http.Client{Transport: plainOnly{t, "173.245.48.0/20\n"}}
	if v4, v6, err := fetchCloudflareIPs(context.Background(), client); !errors.Is(err, remotedata.ErrNoReader) || v4 != nil || v6 != nil {
		t.Errorf("cloudflare = %v %v, %v", v4, v6, err)
	}
}

func TestCloudflareRejectsPaddedWideRange(t *testing.T) {
	for _, cidr := range []string{"192.0.2.1/008", "::ffff:192.0.2.1/095"} {
		client := &http.Client{Transport: fixedBody("192.0.2.0/24\n" + cidr + "\n")}
		if got, err := fetchCIDRList(t.Context(), client, cfIPv4URL); got != nil || err == nil {
			t.Errorf("accepted partial list %v after dropping %q", got, cidr)
		}
	}
}

func TestRangeListsRejectWrongFamily(t *testing.T) {
	client := &http.Client{Transport: fixedBody("192.0.2.0/24\n")}
	v4, v6, err := fetchCloudflareIPs(t.Context(), client)
	if err == nil || len(v4) != 1 || v6 != nil {
		t.Errorf("Cloudflare lists %v, %v, %v", v4, v6, err)
	}
}
