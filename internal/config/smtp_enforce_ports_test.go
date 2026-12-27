package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestSMTPEnforcePortLimitWarnsAndStarts(t *testing.T) {
	ports := func(n int) (list []int) {
		for i := range n {
			list = append(list, 2000+i)
		}
		return list
	}
	for _, tc := range []struct {
		name    string
		enforce bool
		ports   []int
		ignored []int
	}{
		{"at the limit", true, ports(MaxSMTPEnforcePorts), nil},
		{"repeats do not count", true, append(ports(MaxSMTPEnforcePorts), 2000, 2001), nil},
		{"past the limit", true, append(ports(MaxSMTPEnforcePorts), 2000, 25, 587, 25), []int{25, 587}},
		{"detection only", false, ports(MaxSMTPEnforcePorts + 5), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list := strings.Join(strings.Fields(fmt.Sprint(tc.ports)), ", ")
			cfg, err := LoadBytes(fmt.Appendf(nil, `hostname: test
detection:
  direct_smtp_egress:
    enabled: true
    ports: %s
bpf_enforcement:
  enabled: %t
  direct_smtp_egress: true
`, list, tc.enforce))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(cfg.Detection.DirectSMTPEgress.Ports, tc.ports) {
				t.Errorf("detector ports = %v, want %v", cfg.Detection.DirectSMTPEgress.Ports, tc.ports)
			}
			var got []string
			for _, r := range ValidateDaemonStartup(cfg) {
				if r.Level == "error" {
					t.Errorf("startup rejected config: %v", r)
				}
				if r.Level == "warn" && r.Field == "detection.direct_smtp_egress.ports" {
					got = append(got, r.Message)
				}
			}
			if tc.ignored == nil {
				if len(got) != 0 {
					t.Errorf("unexpected warnings %q", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0], fmt.Sprint(tc.ignored)) {
				t.Errorf("warnings %q, want one naming %v", got, tc.ignored)
			}
		})
	}
}
