package main

import (
	"io"
	"testing"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/firewall"
)

func centralLiftRecord(ip string) actionlog.Record {
	return actionlog.Record{
		V: actionlog.SchemaVersion, Timestamp: joinTS, Op: "respond.block_ip", Action: "central_lift",
		Actor: actionlog.Daemon, Target: ip, Reason: "withdrawn", Result: actionlog.Applied,
	}
}

// A central withdrawal records one action for a block, a challenge or
// both. Only a block removal also has a firewall audit row.
func TestRunJoinsCentralLiftLogs(t *testing.T) {
	f := newJoinFixture(t)
	block := centralLiftRecord("203.0.113.9")
	challenge := centralLiftRecord("2001:db8::9")
	f.actionRows = encodeLines(t, block, challenge)
	f.firewallRows = encodeLines(t, firewall.AuditEntry{
		Timestamp: joinTS, Action: "lift", IP: block.Target,
		Reason: "central lift: " + block.Reason, Source: firewall.SourceAutoResponse,
	})
	f.write(t)
	if err := testRun().execute(f.args(), io.Discard); err != nil {
		t.Fatal(err)
	}
	actions, actionText := readGzipRows(t, f.actionsOut)
	audits, auditText := readGzipRows(t, f.firewallOut)
	if len(actions) != 2 || len(audits) != 1 || audits[0]["action"] != "lift" {
		t.Fatalf("unexpected actions %v or firewall rows %v", actions, audits)
	}
	a := NewAnonymizer(testSalt())
	for i, target := range []string{a.IPv4(block.Target), a.IPv6(challenge.Target)} {
		row := actions[i]
		if row["action"] != "central_lift" || row["target_kind"] != "ip" || row["target"] != target ||
			row["result"] != "applied" || row["actor"] != "daemon" {
			t.Fatalf("unexpected lift action %v", row)
		}
	}
	if actions[0]["target"] != audits[0]["target"] {
		t.Fatal("firewall and action logs mapped the same address differently")
	}
	assertNoPlanted(t, "lift logs", actionText+auditText, []string{block.Target, challenge.Target, block.Reason})
}

func TestCentralLiftRequiresDaemonAddressRemoval(t *testing.T) {
	a := NewAnonymizer(testSalt())
	base := centralLiftRecord("192.0.2.1")
	out, err := a.Action(base)
	if err != nil || a.VerifyAction(out) != nil || !compareActionShape(out) {
		t.Fatalf("central lift rejected: %+v, %v", out, err)
	}
	steps, legacy, err := comparisonEvidence([]anonAction{out})
	if err != nil || len(steps) != 0 || len(legacy) != 0 {
		t.Fatalf("lift counted as a block: %v, %v, %v", steps, legacy, err)
	}
	for _, change := range []func(*actionlog.Record){
		func(r *actionlog.Record) { r.Action = "lift" },
		func(r *actionlog.Record) { r.Op = "operate.manual_firewall" },
		func(r *actionlog.Record) { r.Actor = actionlog.CLI },
		func(r *actionlog.Record) { r.Result = actionlog.DryRun },
		func(r *actionlog.Record) { r.Target = "" },
		func(r *actionlog.Record) { r.Target = "192.0.2.0/24" },
		func(r *actionlog.Record) { r.Target = "192.0.2.1:443/tcp" },
		func(r *actionlog.Record) { r.Count = 1 },
		func(r *actionlog.Record) { r.ActionID = "unrelated" },
	} {
		row := base
		change(&row)
		if _, err := validateAction(row); err == nil {
			t.Errorf("accepted invalid lift %+v", row)
		}
	}
	for _, change := range []func(*anonAction){
		func(o *anonAction) { o.Op = "operate.manual_firewall" },
		func(o *anonAction) { o.Actor = string(actionlog.CLI) },
		func(o *anonAction) { o.Result = string(actionlog.DryRun) },
		func(o *anonAction) { o.anonTarget = anonTarget{TargetKind: "empty"} },
		func(o *anonAction) { o.TargetKind, o.TargetPrefix = "cidr", 24 },
		func(o *anonAction) { o.ActionID = a.ID(idAction, "unrelated") },
		func(o *anonAction) { o.Count = 1 },
	} {
		row := out
		change(&row)
		if a.VerifyAction(row) == nil || compareActionShape(row) {
			t.Errorf("verified invalid lift %+v", row)
		}
	}
}
