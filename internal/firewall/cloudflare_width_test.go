package firewall

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

type fixedBody string

func (b fixedBody) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
}

// Web traffic from a listed range skips the block list, so one range far wider
// than any Cloudflare holds makes the whole list untrustworthy.
func TestCloudflareListWithATooWideRangeIsRefused(t *testing.T) {
	for _, wide := range []string{"0.0.0.0/0", "0.0.0.0/1", "104.0.0.0/8", "::/0", "2000::/3", "2400::/16", "::ffff:0:0/96"} {
		got, err := fetchCIDRList(context.Background(), &http.Client{Transport: fixedBody("173.245.48.0/20\n" + wide + "\n")}, cfIPv4URL)
		if err == nil || got != nil || !strings.Contains(err.Error(), netip.MustParsePrefix(wide).String()) {
			t.Errorf("%s: %v, err = %v", wide, got, err)
		}
	}
	const real = "104.16.0.0/12\n172.64.0.0/13\n162.158.0.0/15\n2a06:98c0::/29\n2400:cb00::/32\n"
	if got, err := fetchCIDRList(context.Background(), &http.Client{Transport: fixedBody(real)}, cfIPv4URL); err != nil || len(got) != 5 {
		t.Errorf("published ranges: %v, err = %v", got, err)
	}
}

func TestCloudflareRejectsMappedAddressesBeforeMasking(t *testing.T) {
	for _, cidr := range []string{"::ffff:192.0.2.1/95", "::ffff:192.0.2.1/96", "::ffff:192.0.2.1/120"} {
		client := &http.Client{Transport: fixedBody("192.0.2.0/24\n" + cidr + "\n")}
		if got, err := fetchCIDRList(t.Context(), client, cfIPv4URL); got != nil || err == nil {
			t.Errorf("accepted %q: %v, %v", cidr, got, err)
		}
	}
}
