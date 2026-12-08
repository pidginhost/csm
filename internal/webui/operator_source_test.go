package webui

import (
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// sourceBlocker records the source each operator change names.
type sourceBlocker struct {
	*fullBlocker
	sources map[string]string
	subnet  firewall.ActionRequest
	budget  *firewall.ScanAdmission
}

func (b *sourceBlocker) BlockIPForce(ip, _, source string, _ time.Duration) error {
	b.sources[ip] = source
	return nil
}

func (b *sourceBlocker) BlockIPForcePreserveLifetime(ip, _, source string, _ time.Duration) error {
	b.sources[ip] = source
	return nil
}

func (b *sourceBlocker) AllowIP(ip, _, source string) error {
	b.sources[ip] = source
	return nil
}

func (b *sourceBlocker) TempAllowIP(ip, _, source string, _ time.Duration) error {
	b.sources[ip] = source
	return nil
}

func (b *sourceBlocker) BlockSubnetRequest(req firewall.ActionRequest, budget *firewall.ScanAdmission) error {
	b.subnet, b.budget = req, budget
	b.sources[req.Target] = req.Source
	return nil
}

// An operator's own reason text says nothing about where a change came
// from, so every Web UI firewall change names its source itself.
func TestWebUIFirewallChangesNameTheirSource(t *testing.T) {
	b := &sourceBlocker{fullBlocker: newFullBlocker(), sources: map[string]string{}}
	s := newTestServerWithFirewall(t, "tok")
	s.blocker = b
	for _, call := range []func(){
		func() {
			s.apiBlockIP(httptest.NewRecorder(), jsonPost("/api/v1/block-ip", `{"ip":"203.0.113.81","reason":"spam reviews"}`))
		},
		func() {
			s.apiFirewallAllowIP(httptest.NewRecorder(), jsonPost("/api/v1/firewall/allow", `{"ip":"203.0.113.82","reason":"office"}`))
		},
		func() {
			s.apiFirewallAllowIP(httptest.NewRecorder(), jsonPost("/api/v1/firewall/allow", `{"ip":"203.0.113.83","reason":"office","duration":"4h"}`))
		},
		func() {
			s.apiFirewallDenySubnet(httptest.NewRecorder(), jsonPost("/api/v1/firewall/deny-subnet", `{"cidr":"198.51.100.0/24","reason":"scanner","duration":"2h"}`))
		},
		func() {
			if err := s.blockIPPreservingLifetime("203.0.113.84", "spam reviews", 24*time.Hour); err != nil {
				t.Fatal(err)
			}
		},
		func() {
			s.apiThreatWhitelistIP(httptest.NewRecorder(), jsonPost("/api/v1/threat/whitelist-ip", `{"ip":"203.0.113.85"}`))
		},
	} {
		call()
	}
	want := map[string]string{
		"203.0.113.81":    firewall.SourceWebUI,
		"203.0.113.82":    firewall.SourceWebUI,
		"203.0.113.83":    firewall.SourceWebUI,
		"198.51.100.0/24": firewall.SourceWebUI,
		"203.0.113.84":    firewall.SourceWebUI,
		// The threat page's whitelist keeps its own label.
		"203.0.113.85": firewall.SourceWhitelist,
	}
	if b.subnet.TTL != 2*time.Hour || b.subnet.Automatic || b.subnet.ID != "" || b.budget != nil {
		t.Errorf("timed operator subnet request = %+v, budget = %+v", b.subnet, b.budget)
	}
	if !reflect.DeepEqual(b.sources, want) {
		t.Fatalf("sources = %v, want %v", b.sources, want)
	}
}
