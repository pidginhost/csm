package firewall

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestFetchCIDRListRefusesAnOversizedList(t *testing.T) {
	body := strings.Repeat("198.51.100.0/24\n", 1<<18)
	client := geoIPTestClient(http.StatusOK, io.NopCloser(strings.NewReader(body)))
	if cidrs, err := fetchCIDRList(t.Context(), client, "https://example.test/ips"); err == nil {
		t.Fatalf("accepted %d ranges", len(cidrs))
	}
}
