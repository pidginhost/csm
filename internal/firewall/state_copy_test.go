package firewall

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
)

// The types as released in 4.26.0, whose downgrade must find every row. Do
// not update them with the current ones.
type released4260State struct {
	Blocked []struct {
		IP         string            `json:"ip"`
		Reason     string            `json:"reason"`
		Source     string            `json:"source,omitempty"`
		BlockedAt  time.Time         `json:"blocked_at"`
		ExpiresAt  time.Time         `json:"expires_at"`
		ActionID   string            `json:"action_id,omitempty"`
		Unverified bool              `json:"unverified,omitempty"`
		Automatic  bool              `json:"automatic,omitempty"`
		LoginSpray bool              `json:"login_spray,omitempty"`
		Held       released4260Stamp `json:"held,omitzero"`
	} `json:"blocked"`
	BlockedNet []struct {
		CIDR       string            `json:"cidr"`
		Reason     string            `json:"reason"`
		Source     string            `json:"source,omitempty"`
		BlockedAt  time.Time         `json:"blocked_at"`
		ExpiresAt  time.Time         `json:"expires_at,omitempty"`
		Automatic  bool              `json:"automatic,omitempty"`
		ActionID   string            `json:"action_id,omitempty"`
		Unverified bool              `json:"unverified,omitempty"`
		Held       released4260Stamp `json:"held,omitzero"`
	} `json:"blocked_nets"`
	Allowed []struct {
		IP        string    `json:"ip"`
		Reason    string    `json:"reason"`
		Source    string    `json:"source,omitempty"`
		Port      int       `json:"port,omitempty"`
		ExpiresAt time.Time `json:"expires_at,omitempty"`
	} `json:"allowed"`
	PortAllowed []struct {
		IP     string `json:"ip"`
		Port   int    `json:"port"`
		Proto  string `json:"proto"`
		Reason string `json:"reason"`
		Source string `json:"source,omitempty"`
	} `json:"port_allowed"`
}

type released4260Stamp struct {
	At    time.Time `json:"at"`
	Until time.Time `json:"until,omitzero"`
}

func copySample() FirewallState {
	at := time.Date(2026, 1, 2, 3, 4, 5, 678901234, time.UTC)
	held := HeldStamp{At: at, Until: at.Add(time.Hour)}
	return FirewallState{
		Blocked: []BlockedEntry{
			{IP: "192.0.2.1", Reason: "a <b> & c \u2028", Source: "manual", BlockedAt: at, ExpiresAt: at.Add(time.Hour), ActionID: "act_one", Unverified: true, Automatic: true, LoginSpray: true, Held: held},
			{IP: "192.0.2.1", Reason: "same address", BlockedAt: at.In(time.FixedZone("", 7200))},
		},
		BlockedNet: []SubnetEntry{{CIDR: "198.51.100.0/24", Reason: "net", Source: "manual", BlockedAt: at, ExpiresAt: at.Add(time.Hour), Automatic: true, ActionID: "act_two", Unverified: true, Held: held}},
		Allowed:    []AllowedEntry{},
		PortAllowed: []PortAllowEntry{
			{IP: "2001:db8::1", Port: 53, Proto: "udp", Reason: "resolver", Source: "manual"},
		},
	}
}

func mustEncodeState(t *testing.T, s FirewallState) []byte {
	t.Helper()
	data, err := EncodeStateCopy(s, "store-one", 7)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCopyIsReadByReleasedFormat(t *testing.T) {
	want := copySample()
	var old released4260State
	if err := json.Unmarshal(mustEncodeState(t, want), &old); err != nil {
		t.Fatal(err)
	}
	// Written again by that version, every row must still be there.
	data, err := json.MarshalIndent(old, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := DecodeStateFile(data)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := mustJSON(t, got), mustJSON(t, want); a != b {
		t.Fatalf("rows after the released version:\n%s\nwant\n%s", a, b)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestStateCopyRoundTrip(t *testing.T) {
	for name, want := range map[string]FirewallState{
		"rows": copySample(), "nothing": {}, "empty lists": {Blocked: []BlockedEntry{}, PortAllowed: []PortAllowEntry{}},
	} {
		data := mustEncodeState(t, want)
		got, ours, err := DecodeStateFile(data)
		if err != nil || ours == nil || ours.Store != "store-one" || ours.Revision != 7 {
			t.Fatalf("%s: stamp %+v, %v", name, ours, err)
		}
		if mustJSON(t, got) != mustJSON(t, want) || (got.Blocked == nil) != (want.Blocked == nil) {
			t.Fatalf("%s: %+v, want %+v", name, got, want)
		}
		if !bytes.Contains(data, []byte("\n  \"copy\": {")) || !strings.Contains(string(data), "\n  \"blocked\": ") {
			t.Fatalf("%s: layout changed:\n%s", name, data)
		}
	}
}

func TestEditedCopyIsNotOurs(t *testing.T) {
	data := string(mustEncodeState(t, copySample()))
	for name, edit := range map[string][2]string{
		"reason":      {`"same address"`, `"edited"`},
		"added row":   {`"allowed": []`, `"allowed": [{"ip": "192.0.2.9", "reason": "mine"}]`},
		"removed row": {`"port_allowed": [`, `"old_port_allowed": [`},
		"time":        {"2026-01-02T03:04:05.678901234Z", "2026-01-02T03:04:05.678901235Z"},
		"digest":      {`"sha256": "`, `"sha256": "0`},
		"no store":    {`"store": "store-one"`, `"store": ""`},
		"no revision": {`"revision": 7`, `"revision": 0`},
		"bad stamp":   {`"revision": 7`, `"revision": "7"`},
	} {
		if !strings.Contains(data, edit[0]) {
			t.Fatalf("%s: nothing to edit in\n%s", name, data)
		}
		_, ours, err := DecodeStateFile([]byte(strings.Replace(data, edit[0], edit[1], 1)))
		if err != nil || ours != nil {
			t.Errorf("%s: stamp %+v, %v; an edited file is not our copy", name, ours, err)
		}
	}
	// Only the layout changed.
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(data)); err != nil {
		t.Fatal(err)
	}
	if _, ours, err := DecodeStateFile(compact.Bytes()); err != nil || ours == nil {
		t.Errorf("reformatted copy: %+v, %v", ours, err)
	}
}

func TestRewriteByOlderVersionDropsStamp(t *testing.T) {
	var old released4260State
	if err := json.Unmarshal(mustEncodeState(t, copySample()), &old); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := atomicio.AtomicWriteJSON(dir+"/state.json", 0o600, old); err != nil {
		t.Fatal(err)
	}
	state, digest, err := readClockResetState(dir, "state.json")
	if err != nil || digest == "" || len(state.Blocked) != 2 {
		t.Fatalf("rewritten rows = %+v, %v", state, err)
	}
	if _, ours, err := DecodeStateFile([]byte(mustJSON(t, old))); err != nil || ours != nil {
		t.Fatalf("stamp %+v, %v", ours, err)
	}
}

func TestDamagedFilesAreErrors(t *testing.T) {
	whole := mustEncodeState(t, copySample())
	for name, data := range map[string][]byte{"empty": nil, "cut": whole[:len(whole)/2], "text": []byte("rows"), "null": []byte("null"), "list": []byte("[]")} {
		if _, ours, err := DecodeStateFile(data); err == nil || ours != nil {
			t.Errorf("%s state file: %+v, %v", name, ours, err)
		}
		if _, ours, err := DecodeLeaseFile(data); err == nil || ours != nil {
			t.Errorf("%s clock file: %+v, %v", name, ours, err)
		}
	}
}

func TestLeaseCopy(t *testing.T) {
	want := LeaseCheckpoint{Lease: time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC), BootID: "boot", SinceBoot: time.Minute}
	data, err := EncodeLeaseCopy(want, "store-one", 7)
	if err != nil {
		t.Fatal(err)
	}
	got, ours, err := DecodeLeaseFile(data)
	if err != nil || got != want || !reflect.DeepEqual(ours, &CopyStamp{Store: "store-one", Revision: 7, SHA256: ours.SHA256}) {
		t.Fatalf("clock = %+v, %+v, %v", got, ours, err)
	}
	var old struct {
		Lease     time.Time     `json:"lease"`
		BootID    string        `json:"boot_id"`
		SinceBoot time.Duration `json:"since_boot"`
	}
	if err = json.Unmarshal(data, &old); err != nil || !old.Lease.Equal(want.Lease) || old.BootID != "boot" || old.SinceBoot != time.Minute {
		t.Fatalf("released clock = %+v, %v", old, err)
	}
	if _, ours, err = DecodeLeaseFile([]byte(mustJSON(t, old))); err != nil || ours != nil {
		t.Fatalf("clock saved by an older version: %+v, %v", ours, err)
	}
}
