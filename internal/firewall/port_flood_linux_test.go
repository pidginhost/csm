//go:build linux

package firewall

import (
	"reflect"
	"slices"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// TestBuildPortFloodExprsIPv4IsPerSourceIP asserts that a port_flood rule
// meters the rate per source IP (via Dynset on an IPv4 meter set), not globally.
func TestBuildPortFloodExprsIPv4IsPerSourceIP(t *testing.T) {
	meter := &nftables.Set{Name: "meter_pf_tcp_25_v4", ID: 7}
	pf := PortFloodRule{Port: 25, Proto: "tcp", Hits: 600, Seconds: 300}

	exprs := buildPortFloodExprs(pf, meter, portFloodIPv4)

	// The rule must restrict to IPv4 (NFPROTO_IPV4 = 2) before loading saddr,
	// otherwise IPv6 packets would key the v4 meter with junk bytes.
	if !hasNFProtoFilter(exprs, 2) {
		t.Error("rule must restrict to NFPROTO_IPV4 before loading saddr")
	}

	// The rule must load source IP from the network header (offset 12, len 4).
	if !hasSourceIPLoad(exprs, 12, 4) {
		t.Error("rule must load source IP (PayloadBaseNetworkHeader offset 12 len 4)")
	}

	// The rate limit must be wrapped in a Dynset that updates the meter set
	// per source IP, so each IP gets its own token bucket.
	dyn := findDynset(exprs)
	if dyn == nil {
		t.Fatal("rule must contain expr.Dynset (per-source-IP meter)")
	}
	if dyn.SetName != meter.Name {
		t.Errorf("Dynset.SetName = %q, want %q", dyn.SetName, meter.Name)
	}
	if dyn.SetID != meter.ID {
		t.Errorf("Dynset.SetID = %d, want %d", dyn.SetID, meter.ID)
	}
	if dyn.Operation != 1 {
		t.Errorf("Dynset.Operation = %d, want 1 (NFT_DYNSET_OP_UPDATE)", dyn.Operation)
	}

	// And the inner expression must be the Limit (token bucket per entry).
	var foundLimit *expr.Limit
	for _, e := range dyn.Exprs {
		if l, ok := e.(*expr.Limit); ok {
			foundLimit = l
			break
		}
	}
	if foundLimit == nil {
		t.Fatal("Dynset must contain an inner expr.Limit (per-IP token bucket)")
	}

	// 600 hits / 300s = 120 packets/min.
	if foundLimit.Rate != 120 {
		t.Errorf("Limit.Rate = %d, want 120 (600 hits / 300s)", foundLimit.Rate)
	}
	if foundLimit.Unit != expr.LimitTimeMinute {
		t.Errorf("Limit.Unit = %v, want LimitTimeMinute", foundLimit.Unit)
	}
	if !foundLimit.Over {
		t.Error("Limit.Over must be true (drop when rate exceeded)")
	}

	// The rule must end in a Drop verdict.
	if !endsWithDrop(exprs) {
		t.Error("rule must end with VerdictDrop")
	}
}

func TestBuildPortFloodExprsIPv6IsPerSourceIP(t *testing.T) {
	meter := &nftables.Set{Name: "meter_pf_tcp_25_v6", ID: 8}
	pf := PortFloodRule{Port: 25, Proto: "tcp", Hits: 600, Seconds: 300}

	exprs := buildPortFloodExprs(pf, meter, portFloodIPv6)

	if !hasNFProtoFilter(exprs, 10) {
		t.Error("rule must restrict to NFPROTO_IPV6 before loading saddr")
	}
	if !hasSourceIPLoad(exprs, 8, 16) {
		t.Error("rule must load IPv6 source IP (PayloadBaseNetworkHeader offset 8 len 16)")
	}
	dyn := findDynset(exprs)
	if dyn == nil {
		t.Fatal("rule must contain expr.Dynset (per-source-IP meter)")
	}
	if dyn.SetName != meter.Name {
		t.Errorf("Dynset.SetName = %q, want %q", dyn.SetName, meter.Name)
	}
	if !endsWithDrop(exprs) {
		t.Error("rule must end with VerdictDrop")
	}
}

// One subscriber owns a whole /64, so rotating inside it must not open a fresh
// bucket per address.
func TestBuildPortFloodExprsIPv6MetersThePrefix(t *testing.T) {
	meter := &nftables.Set{Name: "meter_pf_tcp_25_v6", ID: 8}
	exprs := buildPortFloodExprs(PortFloodRule{Port: 25, Proto: "tcp", Hits: 600, Seconds: 300}, meter, portFloodIPv6)
	at := slices.IndexFunc(exprs, func(ex expr.Any) bool { _, ok := ex.(*expr.Dynset); return ok })
	if at < 2 {
		t.Fatalf("no source key before the meter: %v", exprs)
	}
	if !reflect.DeepEqual(exprs[at-2:at], ipv6Saddr64Key()) {
		t.Errorf("meter key is not the /64 the other IPv6 meters use: %+v", exprs[at-2:at])
	}
}

// TestBuildPortFloodExprs_FiltersTargetPort verifies that the rule only fires
// for the configured port, not all TCP traffic.
func TestBuildPortFloodExprs_FiltersTargetPort(t *testing.T) {
	meter := &nftables.Set{Name: "meter_pf_tcp_25_v4", ID: 1}

	for _, port := range []int{25, 465, 587} {
		pf := PortFloodRule{Port: port, Proto: "tcp", Hits: 600, Seconds: 300}
		exprs := buildPortFloodExprs(pf, meter, portFloodIPv4)
		if !hasDestPortFilter(exprs, port) {
			t.Errorf("port %d: rule must filter on transport-header dport", port)
		}
	}
}

func TestBuildPortFloodExprs_NilMeterReturnsNil(t *testing.T) {
	pf := PortFloodRule{Port: 25, Proto: "tcp", Hits: 600, Seconds: 300}
	if got := buildPortFloodExprs(pf, nil, portFloodIPv4); got != nil {
		t.Errorf("buildPortFloodExprs with nil meter must return nil, got %d exprs", len(got))
	}
}

func TestBuildPortFloodExprs_ZeroRateReturnsNil(t *testing.T) {
	meter := &nftables.Set{Name: "meter_pf_tcp_25_v4", ID: 1}
	pf := PortFloodRule{Port: 25, Proto: "tcp", Hits: 0, Seconds: 300}
	if got := buildPortFloodExprs(pf, meter, portFloodIPv4); got != nil {
		t.Errorf("buildPortFloodExprs with Hits=0 must return nil, got %d exprs", len(got))
	}
}

func TestPortFloodMeterNameSeparatesPortProtoAndFamily(t *testing.T) {
	cases := map[string]PortFloodRule{
		"meter_pf_tcp_25_v4":  {Port: 25, Proto: "tcp", Hits: 600, Seconds: 300},
		"meter_pf_tcp_465_v4": {Port: 465, Proto: "tcp", Hits: 600, Seconds: 300},
		"meter_pf_udp_25_v4":  {Port: 25, Proto: "udp", Hits: 600, Seconds: 300},
		"meter_pf_tcp_25_v6":  {Port: 25, Proto: "tcp", Hits: 600, Seconds: 300},
	}
	for want, pf := range cases {
		family := portFloodIPv4
		if want[len(want)-2:] == "v6" {
			family = portFloodIPv6
		}
		if got := portFloodMeterName(pf, family); got != want {
			t.Errorf("portFloodMeterName(%+v, %s) = %q, want %q", pf, family.name, got, want)
		}
	}
}

// TestDefaultPortFloodTolerantOfNormalMUABursts encodes the operational
// requirement: the default per-IP rate must be high enough that a single
// Thunderbird/iPhone client opening 10-15 parallel SMTP connections (typical
// when sending one email with attachments, or batch IMAP+SMTP sync) does not
// trip the limiter. Anything below ~60/min/IP would fail real users.
func TestDefaultPortFloodTolerantOfNormalMUABursts(t *testing.T) {
	cfg := DefaultConfig()
	const minTolerableRatePerMin = 60

	for _, pf := range cfg.PortFlood {
		if pf.Hits <= 0 || pf.Seconds <= 0 {
			t.Errorf("port %d default has invalid rate hits=%d seconds=%d", pf.Port, pf.Hits, pf.Seconds)
			continue
		}
		ratePerMin := pf.Hits * 60 / pf.Seconds
		if ratePerMin < minTolerableRatePerMin {
			t.Errorf("port %d default %d/min is too low for normal MUA bursts (need >= %d/min)",
				pf.Port, ratePerMin, minTolerableRatePerMin)
		}
	}
}

// helpers --------------------------------------------------------------------

func hasNFProtoFilter(exprs []expr.Any, nfproto byte) bool {
	for i := 0; i < len(exprs)-1; i++ {
		m, ok := exprs[i].(*expr.Meta)
		if !ok || m.Key != expr.MetaKeyNFPROTO {
			continue
		}
		c, ok := exprs[i+1].(*expr.Cmp)
		if !ok || c.Op != expr.CmpOpEq {
			continue
		}
		if len(c.Data) == 1 && c.Data[0] == nfproto {
			return true
		}
	}
	return false
}

func hasSourceIPLoad(exprs []expr.Any, offset, length uint32) bool {
	for _, e := range exprs {
		p, ok := e.(*expr.Payload)
		if !ok {
			continue
		}
		if p.Base == expr.PayloadBaseNetworkHeader && p.Offset == offset && p.Len == length {
			return true
		}
	}
	return false
}

func hasDestPortFilter(exprs []expr.Any, port int) bool {
	for i := 0; i < len(exprs)-1; i++ {
		p, ok := exprs[i].(*expr.Payload)
		if !ok || p.Base != expr.PayloadBaseTransportHeader || p.Offset != 2 || p.Len != 2 {
			continue
		}
		c, ok := exprs[i+1].(*expr.Cmp)
		if !ok || c.Op != expr.CmpOpEq || len(c.Data) != 2 {
			continue
		}
		got := int(c.Data[0])<<8 | int(c.Data[1])
		if got == port {
			return true
		}
	}
	return false
}

func findDynset(exprs []expr.Any) *expr.Dynset {
	for _, e := range exprs {
		if d, ok := e.(*expr.Dynset); ok {
			return d
		}
	}
	return nil
}

func endsWithDrop(exprs []expr.Any) bool {
	if len(exprs) == 0 {
		return false
	}
	v, ok := exprs[len(exprs)-1].(*expr.Verdict)
	return ok && v.Kind == expr.VerdictDrop
}
