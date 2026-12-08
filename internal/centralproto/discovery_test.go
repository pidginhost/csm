package centralproto

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	cpt "github.com/pidginhost/csm/internal/centralproto/centralprototest"
)

var discoveryIssued = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func discoveryPayload() map[string]any {
	return map[string]any{
		"issued_at":     discoveryIssued.Format(cpt.TimeLayout),
		"expires_at":    discoveryIssued.Add(14 * 24 * time.Hour).Format(cpt.TimeLayout),
		"min_reader":    1,
		"pull_interval": 3600,
		"formats": []any{map[string]any{
			"format": 2, "status": "current",
			"list_url":   "https://rep.pidginhost.net/v2/list",
			"report_url": "https://rep.pidginhost.net/v2/report",
		}},
		"signing_certs":    []any{json.RawMessage(cpt.Cert(cpt.Key("root-a"), pubOf("sig-1"), certFrom, certTo))},
		"revoked_keys":     []any{idOf("sig-2")},
		"root_revocations": []any{},
	}
}

func signedDiscovery(payload any, roots ...string) []byte {
	var sigs []cpt.Sig
	for _, r := range roots {
		sigs = append(sigs, cpt.Sig{Key: cpt.Key(r), Typ: TypeDiscovery})
	}
	return cpt.File(payload, sigs...)
}

func firstFormat(p map[string]any) map[string]any { return p["formats"].([]any)[0].(map[string]any) }

func TestOpenDiscoveryAccepts(t *testing.T) {
	d, revoked, err := OpenDiscovery(signedDiscovery(discoveryPayload(), "root-a"), testTrust())
	if err != nil || len(revoked) != 0 {
		t.Fatalf("OpenDiscovery = %v, %v", revoked, err)
	}
	want := Format{Format: 2, Status: "current", ListURL: "https://rep.pidginhost.net/v2/list", ReportURL: "https://rep.pidginhost.net/v2/report"}
	if !d.IssuedAt.Equal(discoveryIssued) || d.MinReader != 1 || d.PullInterval != 3600 ||
		len(d.Formats) != 1 || d.Formats[0] != want || !slices.Equal(d.RevokedKeys, []string{idOf("sig-2")}) ||
		d.Root != (Provenance{RootKeyID: idOf("root-a")}) {
		t.Fatalf("discovery = %+v", d)
	}
}

func TestOpenDiscoveryPayloadRules(t *testing.T) {
	refuse := map[string]func(p map[string]any){
		"pull_interval 0":           func(p map[string]any) { p["pull_interval"] = 0 },
		"min_reader 0":              func(p map[string]any) { p["min_reader"] = 0 },
		"min_reader missing":        func(p map[string]any) { delete(p, "min_reader") },
		"formats item no report":    func(p map[string]any) { delete(firstFormat(p), "report_url") },
		"formats item not object":   func(p map[string]any) { p["formats"] = []any{2} },
		"end_of_support soon":       func(p map[string]any) { firstFormat(p)["end_of_support"] = "soon" },
		"signing_certs [1]":         func(p map[string]any) { p["signing_certs"] = []any{1} },
		"revoked_keys empty string": func(p map[string]any) { p["revoked_keys"] = []any{""} },
		"revoked_keys number":       func(p map[string]any) { p["revoked_keys"] = []any{1} },
		"five root_revocations": func(p map[string]any) {
			p["root_revocations"] = []any{map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}}
		},
		"root_revocations [\"x\"]": func(p map[string]any) { p["root_revocations"] = []any{"x"} },
		"issued_at null":           func(p map[string]any) { p["issued_at"] = nil },
		"expires_at a number":      func(p map[string]any) { p["expires_at"] = 1 },
		"formats null":             func(p map[string]any) { p["formats"] = nil },
	}
	for name, edit := range refuse {
		p := discoveryPayload()
		edit(p)
		if _, _, err := OpenDiscovery(signedDiscovery(p, "root-a"), testTrust()); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want malformed", name, err)
		}
	}
	accept := map[string]func(p map[string]any){
		"status beta":         func(p map[string]any) { firstFormat(p)["status"] = "beta" },
		"format 9":            func(p map[string]any) { firstFormat(p)["format"] = 9 },
		"end_of_support null": func(p map[string]any) { firstFormat(p)["end_of_support"] = nil },
		"unknown member":      func(p map[string]any) { p["next_rotation"] = map[string]any{"x": 1} },
		"empty arrays":        func(p map[string]any) { p["signing_certs"] = []any{}; p["revoked_keys"] = []any{} },
	}
	for name, edit := range accept {
		p := discoveryPayload()
		edit(p)
		if _, _, err := OpenDiscovery(signedDiscovery(p, "root-a"), testTrust()); err != nil {
			t.Errorf("%s: err = %v, want accepted", name, err)
		}
	}
	p := discoveryPayload()
	firstFormat(p)["end_of_support"] = "2026-03-01T00:00:00Z"
	d, _, err := OpenDiscovery(signedDiscovery(p, "root-a"), testTrust())
	if err != nil || !d.Formats[0].EndOfSupport.Equal(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("end_of_support: %+v, %v", d, err)
	}
}

func TestOpenDiscoveryOrder(t *testing.T) {
	broken := discoveryPayload()
	broken["pull_interval"] = "often"
	if _, _, err := OpenDiscovery(signedDiscovery(broken, "root-x"), testTrust()); !errors.Is(err, ErrMalformed) {
		t.Errorf("root-x, broken payload: err = %v, want malformed", err)
	}
	if _, _, err := OpenDiscovery(signedDiscovery(discoveryPayload(), "root-x"), testTrust()); !errors.Is(err, ErrUntrusted) {
		t.Errorf("root-x: err = %v, want untrusted", err)
	}
	snapshot := cpt.File(broken, cpt.Sig{Key: cpt.Key("root-a"), Typ: TypeSnapshot})
	if _, _, err := OpenDiscovery(snapshot, testTrust()); !errors.Is(err, ErrWrongType) {
		t.Errorf("snapshot-typed: err = %v, want wrong_type", err)
	}
	none := cpt.File(broken, cpt.Sig{Key: cpt.Key("root-a"), Protected: map[string]any{"alg": "none", "typ": TypeDiscovery}})
	if _, _, err := OpenDiscovery(none, testTrust()); !errors.Is(err, ErrUntrusted) {
		t.Errorf("no usable signature: err = %v, want untrusted", err)
	}
	if _, _, err := OpenDiscovery([]byte(`{"payload":`), testTrust()); !errors.Is(err, ErrMalformed) {
		t.Errorf("not JSON: err = %v, want malformed", err)
	}
}

func TestOpenDiscoveryRevocationsSurviveRefusal(t *testing.T) {
	p := discoveryPayload()
	p["root_revocations"] = []any{revocation("root-b", "", idOf("root-a"), true)}
	d, revoked, err := OpenDiscovery(signedDiscovery(p, "root-a"), testTrust())
	if !errors.Is(err, ErrUntrusted) || d != nil || !slices.Equal(revoked, []string{idOf("root-a")}) {
		t.Fatalf("root-a only: %v, %v, %v", d, revoked, err)
	}
	d, revoked, err = OpenDiscovery(signedDiscovery(p, "root-a", "root-b"), testTrust())
	if err != nil || d.Root.RootKeyID != idOf("root-b") || !slices.Equal(revoked, []string{idOf("root-a")}) {
		t.Fatalf("both roots: %+v, %v, %v", d, revoked, err)
	}
	p["root_revocations"] = []any{revocation("root-a", "", idOf("root-a"), true), revocation("root-b", "", idOf("root-b"), true)}
	if d, revoked, err := OpenDiscovery(signedDiscovery(p, "root-a"), testTrust()); err != nil || len(revoked) != 0 || d.Root.RootKeyID != idOf("root-a") {
		t.Fatalf("invalid revocations: %+v, %v, %v", d, revoked, err)
	}
	trust := testTrust()
	trust.RevokedRoots = map[string]bool{}
	p["root_revocations"] = []any{revocation("root-b", "", idOf("root-a"), true)}
	_, _, _ = OpenDiscovery(signedDiscovery(p, "root-a"), trust)
	if len(trust.RevokedRoots) != 0 {
		t.Fatal("OpenDiscovery changed the caller's RevokedRoots")
	}
}

func TestOpenDiscoverySizeCap(t *testing.T) {
	if _, _, err := OpenDiscovery([]byte(strings.Repeat(" ", MaxDiscoveryBytes+1)), testTrust()); !errors.Is(err, ErrMalformed) {
		t.Fatalf("oversize: err = %v", err)
	}
	p := discoveryPayload()
	n := MaxDiscoveryBytes * 3 / 4
	var raw []byte
	for {
		p["pad"] = strings.Repeat("a", n)
		raw = signedDiscovery(p, "root-a")
		if len(raw) <= MaxDiscoveryBytes {
			break
		}
		n -= len(raw) - MaxDiscoveryBytes
	}
	raw = append(raw, strings.Repeat(" ", MaxDiscoveryBytes-len(raw))...)
	if len(raw) != MaxDiscoveryBytes {
		t.Fatalf("built %d bytes", len(raw))
	}
	if _, _, err := OpenDiscovery(raw, testTrust()); err != nil {
		t.Fatalf("exactly MaxDiscoveryBytes: err = %v", err)
	}
	if _, _, err := OpenDiscovery(append(raw, ' '), testTrust()); !errors.Is(err, ErrMalformed) {
		t.Fatalf("MaxDiscoveryBytes+1: err = %v", err)
	}
}

func TestDiscoveryActing(t *testing.T) {
	d := &Discovery{ExpiresAt: discoveryIssued.Add(time.Hour), MinReader: 1}
	if d.Acting(d.ExpiresAt) {
		t.Error("acting at expires_at")
	}
	if !d.Acting(d.ExpiresAt.Add(-time.Second)) {
		t.Error("not acting one second before expires_at")
	}
	d.MinReader = 2
	if d.Acting(d.ExpiresAt.Add(-time.Second)) {
		t.Error("acting with min_reader 2")
	}
}

func TestDiscoveryIgnoresBrokenEmbeddedFile(t *testing.T) {
	broken := json.RawMessage(`{"payload":"e30","payload":"e30"}`)
	p := discoveryPayload()
	p["signing_certs"] = []any{broken}
	p["root_revocations"] = []any{broken, revocation("root-b", "", idOf("root-a"), true)}
	d, revoked, err := OpenDiscovery(signedDiscovery(p, "root-b"), testTrust())
	if err != nil || d == nil || d.Root.RootKeyID != idOf("root-b") || !slices.Equal(revoked, []string{idOf("root-a")}) {
		t.Fatalf("discovery %v, revoked %v, err %v", d, revoked, err)
	}
}
