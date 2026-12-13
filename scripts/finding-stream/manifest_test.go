package main

import (
	"io"
	"testing"

	"github.com/pidginhost/csm/internal/actionlog"
)

func TestManifestRangeParts(t *testing.T) {
	base := admissionRow("block_subnet", "net:203.0.113.0/24", actionlog.Applied)
	base.ActionVersion = 3
	base.Reason += ", replaced ip:203.0.113.1"
	second := admissionRow(base.Action, base.Target, base.Result)
	second.ActionVersion = 1<<32 | 3
	second.Reason += ", continued, replaced ip:203.0.113.2"
	third := admissionRow(base.Action, base.Target, base.Result)
	third.ActionVersion = 2<<32 | 3
	third.Reason += ", continued, replaced ip:203.0.113.3"
	conflict := third
	conflict.Reason += " ip:203.0.113.4"
	executing := admissionRow(base.Action, base.Target, "executing")

	for _, tc := range []struct {
		name string
		rows []actionlog.Record
	}{
		{"out of order", []actionlog.Record{third, second, executing, second, conflict, base}},
		{"partial recording", []actionlog.Record{third, second, executing, second, conflict}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newJoinFixture(t)
			f.actionRows = encodeLines(t, anySlice(tc.rows)...)
			f.write(t)
			if err := testRun().execute(f.args(), io.Discard); err != nil {
				t.Fatal(err)
			}
			m, _ := readManifest(t, f.manifest)
			join := m["join"].(map[string]any)
			results := m["action_results"].(map[string]any)
			if join["durable_rows"] != float64(len(tc.rows)) || join["durable_keys"] != 2.0 ||
				join["durable_identical_duplicates"] != 1.0 || join["durable_conflicting_keys"] != 1.0 ||
				results["applied"] != 1.0 || results["executing"] != 1.0 {
				t.Fatalf("join %v, results %v", join, results)
			}
		})
	}
}

func TestManifestKeepsFullFirewallVersions(t *testing.T) {
	r := actionlog.Record{V: 1, Timestamp: joinTS, Op: "respond.block_ip", Action: "block", Actor: actionlog.Daemon,
		Target: "203.0.113.9", ActionID: "DURABLEACTION0001", ActionVersion: 3, Result: "unknown"}
	next := r
	next.ActionVersion, next.Result = 1<<32|3, "verified"
	if _, err := validateAction(next); err != nil {
		t.Fatal(err)
	}
	c, results := joinRecords(nil, []actionlog.Record{r, next, next}, nil)
	if c.DurableKeys != 2 || c.DurableIdenticalDuplicates != 1 || c.DurableConflictingKeys != 0 ||
		results["unknown"] != 1 || results["verified"] != 1 {
		t.Fatalf("join %+v, results %v", c, results)
	}
}

func TestManifestConflictingActionKinds(t *testing.T) {
	subnet := admissionRow("block_subnet", "net:203.0.113.0/24", actionlog.Applied)
	address := admissionRow("block_ip", "ip:203.0.113.9", actionlog.Failed)
	for _, rows := range [][]actionlog.Record{{subnet, address}, {address, subnet}} {
		c, results := joinRecords(nil, rows, nil)
		if c.DurableKeys != 1 || c.DurableConflictingKeys != 1 || results["applied"] != 1 || results["failed"] != 1 {
			t.Fatalf("join %+v, results %v", c, results)
		}
	}
}
