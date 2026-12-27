package daemon

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

func TestRefreshCloudflareIPsMergesFreshAndCachedFamilies(t *testing.T) {
	orig := fetchCloudflareIPs
	t.Cleanup(func() { fetchCloudflareIPs = orig })
	t.Cleanup(func() { checks.SetCloudflareNets(nil) })

	for name, tc := range map[string]struct {
		fetch func(context.Context) ([]string, []string, error)
		want4 []string
		want6 []string
	}{
		"fresh IPv4": {
			fetch: func(context.Context) ([]string, []string, error) {
				return []string{"198.51.100.0/24"}, nil, errors.New("IPv6 unavailable")
			},
			want4: []string{"198.51.100.0/24"},
			want6: []string{"2400:cb00::/32"},
		},
		"fresh IPv6": {
			fetch: func(context.Context) ([]string, []string, error) {
				return nil, []string{"2001:db8:100::/48"}, errors.New("IPv4 unavailable")
			},
			want4: []string{"173.245.48.0/20"},
			want6: []string{"2001:db8:100::/48"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			if err := firewall.SaveCFState(state, []string{"173.245.48.0/20"}, []string{"2400:cb00::/32"}, time.Now().Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
			fetchCloudflareIPs = tc.fetch
			d := &Daemon{cfg: &config.Config{StatePath: state}}
			d.refreshCloudflareIPs(context.Background())
			got4, got6 := firewall.LoadCFState(state)
			if len(got4) != 1 || got4[0] != tc.want4[0] || len(got6) != 1 || got6[0] != tc.want6[0] {
				t.Fatalf("saved ranges = %v, %v; want %v, %v", got4, got6, tc.want4, tc.want6)
			}
			for _, ip := range []string{firstAddress(tc.want4[0]), firstAddress(tc.want6[0])} {
				if !checks.IsCloudflareIP(net.ParseIP(ip)) {
					t.Fatalf("checks package did not receive merged Cloudflare range for %s", ip)
				}
			}
		})
	}
}

func TestRefreshCloudflareIPsRestoresCachedRangesAfterFetchFailure(t *testing.T) {
	orig := fetchCloudflareIPs
	t.Cleanup(func() { fetchCloudflareIPs = orig })
	t.Cleanup(func() { checks.SetCloudflareNets(nil) })

	state := t.TempDir()
	refreshed := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := firewall.SaveCFState(state, []string{"173.245.48.0/20"}, []string{"2400:cb00::/32"}, refreshed); err != nil {
		t.Fatal(err)
	}
	fetchCloudflareIPs = func(context.Context) ([]string, []string, error) {
		return nil, nil, os.ErrDeadlineExceeded
	}
	d := &Daemon{cfg: &config.Config{StatePath: state}}
	d.refreshCloudflareIPs(context.Background())

	if got := firewall.LoadCFRefreshTime(state); !got.Equal(refreshed) {
		t.Fatalf("failed fetch rewrote refresh time to %s; want %s", got, refreshed)
	}
	for _, ip := range []string{"173.245.48.1", "2400:cb00::1"} {
		if !checks.IsCloudflareIP(net.ParseIP(ip)) {
			t.Fatalf("cached Cloudflare range was not restored for %s", ip)
		}
	}
}

func TestRefreshCloudflareIPsUsesPartialFirstFetch(t *testing.T) {
	orig := fetchCloudflareIPs
	t.Cleanup(func() { fetchCloudflareIPs = orig })
	t.Cleanup(func() { checks.SetCloudflareNets(nil) })

	state := t.TempDir()
	fetchCloudflareIPs = func(context.Context) ([]string, []string, error) {
		return []string{"198.51.100.0/24"}, nil, errors.New("IPv6 unavailable")
	}
	d := &Daemon{cfg: &config.Config{StatePath: state}}
	d.refreshCloudflareIPs(context.Background())

	got4, got6 := firewall.LoadCFState(state)
	if len(got4) != 1 || got4[0] != "198.51.100.0/24" || len(got6) != 0 {
		t.Fatalf("first partial refresh = %v, %v; want fresh IPv4 retained", got4, got6)
	}
	if !checks.IsCloudflareIP(net.ParseIP("198.51.100.1")) {
		t.Fatal("first partial refresh did not install the available family")
	}
}

func firstAddress(cidr string) string {
	return strings.SplitN(cidr, "/", 2)[0]
}

// A daemon shutting down must not wait on an in-flight Cloudflare fetch. On a
// host that cannot reach cloudflare.com -- an egress-restricted server, exactly
// the shape CSM's own firewall produces -- the startup fetch blocks on two HTTP
// timeouts and the loop never reaches its stop select.
func TestCloudflareRefreshLoop_CancelsFetchOnStop(t *testing.T) {
	orig := fetchCloudflareIPs
	t.Cleanup(func() { fetchCloudflareIPs = orig })

	fetchStarted := make(chan struct{})
	fetchCloudflareIPs = func(ctx context.Context) ([]string, []string, error) {
		close(fetchStarted)
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}

	cfg := &config.Config{}
	cfg.Cloudflare.RefreshHours = 1
	d := New(cfg, nil, nil, "")
	d.wg.Add(1)

	done := make(chan struct{})
	go func() {
		d.cloudflareRefreshLoop()
		close(done)
	}()

	<-fetchStarted
	close(d.stopCh)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh loop did not exit while a fetch was in flight")
	}
}

// Any refresh_hours an installed config holds has to start: the interval
// panicked the loop, and with it the daemon, when it was not positive.
func TestCloudflareRefreshLoop_StartsOnAnyInterval(t *testing.T) {
	orig := fetchCloudflareIPs
	t.Cleanup(func() { fetchCloudflareIPs = orig })
	fetchCloudflareIPs = func(context.Context) ([]string, []string, error) {
		return nil, nil, errors.New("offline")
	}
	for _, hours := range []string{"-1", "0", "720", "3000000"} {
		t.Run(hours, func(t *testing.T) {
			cfg, err := config.LoadBytes([]byte("cloudflare:\n  enabled: true\n  refresh_hours: " + hours + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			cfg.StatePath = t.TempDir()
			d := New(cfg, nil, nil, "")
			d.wg.Add(1)
			close(d.stopCh)
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("refresh loop panicked: %v", r)
				}
			}()
			d.cloudflareRefreshLoop()
		})
	}
}
