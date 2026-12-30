//go:build linux

package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"github.com/pidginhost/csm/internal/actionlog"
)

// memJournal keeps records in memory and notes what state.json held when
// the engine called it.
type memJournal struct {
	path                        string
	calls                       int
	records                     map[string]*JournalRecord
	order                       []string
	atBegin, atFinish           FirewallState
	beginErr, finishErr, ackErr error
}

func (j *memJournal) saved() FirewallState {
	var s FirewallState
	raw, err := os.ReadFile(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return s // a fresh install
	}
	if err == nil {
		err = json.Unmarshal(raw, &s)
	}
	if err != nil {
		panic(err)
	}
	return s
}

func (j *memJournal) BeginFirewallAction(r JournalRecord) error {
	j.calls++
	if j.beginErr != nil {
		return j.beginErr
	}
	j.atBegin = j.saved()
	j.records[r.Request.ID] = &r
	j.order = append(j.order, r.Request.ID)
	return nil
}

func (j *memJournal) FinishFirewallAction(id, phase, detail string, at time.Time, appliedTTL *time.Duration) (JournalRecord, error) {
	j.calls++
	if j.finishErr != nil {
		return JournalRecord{}, j.finishErr
	}
	j.atFinish = j.saved()
	r := j.records[id]
	if appliedTTL != nil {
		r.AppliedTTL = appliedTTL
	}
	r.Phase, r.Detail, r.UpdatedAt, r.AuditPending = phase, detail, at, true
	r.Version++
	if original := j.records[r.Request.UndoOf]; original != nil && phase == JournalApplied {
		original.UndoneBy = id
	}
	return *r, nil
}

func (j *memJournal) LaterFirewallActions(id string) ([]JournalRecord, error) {
	j.calls++
	after := j.order[slices.Index(j.order, id)+1:]
	return j.list(func(r *JournalRecord) bool { return slices.Contains(after, r.Request.ID) })
}

func (j *memJournal) AckFirewallAudit(id string, version uint64) error {
	j.calls++
	if j.ackErr != nil {
		return j.ackErr
	}
	if j.records[id].Version == version {
		j.records[id].AuditPending = false
	}
	return nil
}

func (j *memJournal) FirewallActionRecord(id string) (JournalRecord, error) {
	j.calls++
	if r := j.records[id]; r != nil {
		return *r, nil
	}
	return JournalRecord{}, ErrActionMissing
}

func (j *memJournal) list(keep func(*JournalRecord) bool) (out []JournalRecord, err error) {
	for _, id := range j.order {
		if keep(j.records[id]) {
			out = append(out, *j.records[id])
		}
	}
	return out, nil
}

func (j *memJournal) OpenFirewallActions() ([]JournalRecord, error) {
	j.calls++
	return j.list(func(r *JournalRecord) bool { return r.Open() })
}

func (j *memJournal) UndeliveredFirewallActions() ([]JournalRecord, error) {
	j.calls++
	return j.list(func(r *JournalRecord) bool { return r.AuditPending })
}

func (j *memJournal) last(t *testing.T) JournalRecord {
	t.Helper()
	if len(j.order) == 0 {
		t.Fatal("nothing was journaled")
	}
	return *j.records[j.order[len(j.order)-1]]
}

type durableSink struct {
	records []actionlog.Record
	err     error
}

func (s *durableSink) Write(r actionlog.Record) error { s.records = append(s.records, r); return nil }
func (s *durableSink) WriteDurable(r actionlog.Record) error {
	return s.WriteDurableBatch([]actionlog.Record{r})
}
func (s *durableSink) WriteDurableBatch(rs []actionlog.Record) error {
	if s.err == nil {
		s.records = append(s.records, rs...)
	}
	return s.err
}

type journalFixture struct {
	*batchFixture
	j    *memJournal
	sink *durableSink
	// beforeSend runs when a batch reaches the kernel.
	beforeSend func()
	// answer, when set, replaces the kernel's acknowledgement.
	answer func([]netlink.Message) ([]netlink.Message, error)
}

const (
	journalFree    = "203.0.113.5"
	journalBlocked = "203.0.113.6"
	journalAllowed = "203.0.113.7"
	journalRange   = "203.0.113.64/28"
)

func newJournalFixture(t *testing.T) *journalFixture {
	t.Helper()
	f := &journalFixture{batchFixture: newBatchFixture(t, FirewallState{}), sink: &durableSink{}}
	hour := f.at.Add(time.Hour)
	table := f.e.setBlocked.Table
	set := func(name string, key nftables.SetDatatype, interval bool) *nftables.Set {
		return &nftables.Set{Table: table, Name: name, KeyType: key, Interval: interval}
	}
	f.e.setAllowed, f.e.setAllowed6 = set("allowed_ips", nftables.TypeIPAddr, false), set("allowed_ips6", nftables.TypeIP6Addr, false)
	f.e.setBlockedNet, f.e.setBlockedNet6 = set("blocked_nets", nftables.TypeIPAddr, true), set("blocked_nets6", nftables.TypeIP6Addr, true)
	f.e.liveBlockLookup = func(*nftables.Set, []byte) (bool, error) { return false, nil }
	writeEngineStateFile(t, f.e.statePath, FirewallState{
		Blocked:     []BlockedEntry{{IP: journalBlocked, Reason: "old", Source: SourceAutoResponse, Automatic: true, BlockedAt: f.at, ExpiresAt: hour}},
		BlockedNet:  []SubnetEntry{{CIDR: "198.51.100.64/28", Reason: "old", Source: SourceCLI, BlockedAt: f.at}},
		Allowed:     []AllowedEntry{{IP: journalAllowed, Reason: "old", Source: SourceCLI}},
		PortAllowed: []PortAllowEntry{{IP: journalAllowed, Port: 443, Proto: "tcp", Source: SourceCLI}},
	})
	f.live[journalBlocked] = time.Hour
	f.j = &memJournal{path: filepath.Join(f.e.statePath, "state.json"), records: map[string]*JournalRecord{}}
	f.reply = func(req []netlink.Message) ([]netlink.Message, error) {
		if f.beforeSend != nil {
			f.beforeSend()
		}
		if f.answer != nil {
			return f.answer(req)
		}
		var acks []netlink.Message
		for _, msg := range req {
			if msg.Header.Flags&netlink.Acknowledge != 0 {
				acks = append(acks, netlink.Message{Header: netlink.Header{Length: 4, Type: netlink.Error, Sequence: msg.Header.Sequence, PID: msg.Header.PID}, Data: []byte{0, 0, 0, 0}})
			}
		}
		return acks, nil
	}
	f.e.AttachJournal(f.j)
	actionlog.SetSink(f.sink, "test")
	t.Cleanup(func() { actionlog.SetSink(nil, "") })
	return f
}

type journalCase struct {
	name, operation string
	kernel          bool
	call            func(*Engine) error
	changed         func(FirewallState) bool
}

func hasBlock(s FirewallState, ip string) bool {
	return slices.ContainsFunc(s.Blocked, func(r BlockedEntry) bool { return r.IP == ip })
}

func hasAllow(s FirewallState, ip string) bool {
	return slices.ContainsFunc(s.Allowed, func(r AllowedEntry) bool { return r.IP == ip })
}

func hasRange(s FirewallState, cidr string) bool {
	return slices.ContainsFunc(s.BlockedNet, func(r SubnetEntry) bool { return r.CIDR == cidr })
}

var journalCases = []journalCase{
	{"operator block", "block", true, func(e *Engine) error { return e.BlockIPForce(journalFree, "abuse", SourceCLI, time.Hour) },
		func(s FirewallState) bool { return hasBlock(s, journalFree) }},
	{"automatic block", "block", true, func(e *Engine) error { return e.BlockIP(journalFree, "mail spray", time.Hour) },
		func(s FirewallState) bool { return hasBlock(s, journalFree) }},
	{"mail spray", "block", true, func(e *Engine) error {
		_, err := e.BlockIPRequest(ActionRequest{Target: journalFree, Reason: "mail spray", TTL: time.Hour,
			Automatic: true, LoginSpray: true, Actor: string(actionlog.Daemon)}, nil)
		return err
	}, func(s FirewallState) bool { return hasBlock(s, journalFree) }},
	{"longer block", "promote", true, func(e *Engine) error {
		_, err := e.LengthenBlockWithFindingID(journalBlocked, "repeat", "f1", 48*time.Hour)
		return err
	}, func(s FirewallState) bool { return s.Blocked[0].Reason == "repeat" }},
	{"unblock", "unblock", true, func(e *Engine) error { return e.UnblockIP(journalBlocked) },
		func(s FirewallState) bool { return !hasBlock(s, journalBlocked) }},
	{"allow", "allow", true, func(e *Engine) error { return e.AllowIP(journalFree, "office", SourceCLI) },
		func(s FirewallState) bool { return hasAllow(s, journalFree) }},
	{"timed allow", "temp_allow", true, func(e *Engine) error { return e.TempAllowIP(journalFree, "office", SourceCLI, time.Hour) },
		func(s FirewallState) bool { return hasAllow(s, journalFree) }},
	{"remove allow", "remove_allow", true, func(e *Engine) error { return e.RemoveAllowIP(journalAllowed) },
		func(s FirewallState) bool { return !hasAllow(s, journalAllowed) }},
	{"remove allow by source", "remove_allow", true, func(e *Engine) error { return e.RemoveAllowIPBySource(journalAllowed, SourceCLI) },
		func(s FirewallState) bool { return !hasAllow(s, journalAllowed) }},
	{"port allow", "configure_port_allow", false, func(e *Engine) error { return e.AllowIPPort(journalFree, 25, "tcp", "relay", SourceCLI) },
		func(s FirewallState) bool { return len(s.PortAllowed) == 2 }},
	{"remove port allow", "remove_port_allow", false, func(e *Engine) error { return e.RemoveAllowIPPort(journalAllowed, 443, "tcp") },
		func(s FirewallState) bool { return len(s.PortAllowed) == 0 }},
	{"range", "block_subnet", true, func(e *Engine) error { return e.BlockSubnet(journalRange, "abuse", time.Hour) },
		func(s FirewallState) bool { return hasRange(s, journalRange) }},
	{"automatic range", "block_subnet", true, func(e *Engine) error {
		return e.BlockSubnetRequest(ActionRequest{Target: journalRange, Source: SourceCLI, Automatic: true, TTL: time.Hour}, nil)
	}, func(s FirewallState) bool { return hasRange(s, journalRange) }},
	{"unblock range", "unblock_subnet", true, func(e *Engine) error { return e.UnblockSubnet("198.51.100.64/28") },
		func(s FirewallState) bool { return !hasRange(s, "198.51.100.64/28") }},
	{"flush", "flush", true, func(e *Engine) error { return e.FlushBlocked() },
		func(s FirewallState) bool { return len(s.Blocked) == 0 }},
}

// The intent is on disk before state.json changes, the kernel comes after
// state.json, and the outcome last.
func TestJournalIntentPrecedesState(t *testing.T) {
	for _, tc := range journalCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newJournalFixture(t)
			var atSend []FirewallState
			f.beforeSend = func() {
				if len(f.j.order) != 1 || f.j.last(t).Phase != JournalPlanned {
					t.Error("the kernel changed without an open intent")
				}
				atSend = append(atSend, f.j.saved())
			}
			if err := tc.call(f.e); err != nil {
				t.Fatal(err)
			}
			rec := f.j.last(t)
			if len(f.j.order) != 1 || rec.Request.Operation != tc.operation || rec.Phase != JournalApplied || rec.AuditPending || rec.Request.Actor == "" {
				t.Fatalf("records %v, last %+v", f.j.order, rec)
			}
			if tc.changed(f.j.atBegin) || !tc.changed(f.j.atFinish) {
				t.Fatalf("changed at intent %v, at outcome %v", tc.changed(f.j.atBegin), tc.changed(f.j.atFinish))
			}
			if tc.kernel != (len(atSend) > 0) || slices.ContainsFunc(atSend, func(s FirewallState) bool { return !tc.changed(s) }) {
				t.Fatalf("the kernel was asked %d times, not always after the save", len(atSend))
			}
			// A crash at either end must read back the right outcome.
			// The engine timestamps subnets on its fixture clock. Only
			// temporary allows get their deadline from the system clock.
			wall := f.at
			if tc.operation == "temp_allow" {
				wall = time.Now()
			}
			if phase, detail := rec.verdict(f.j.atBegin, f.at, wall); phase != JournalFailed {
				t.Fatalf("crash before the save reads as %s: %s", phase, detail)
			}
			if phase, detail := rec.verdict(f.j.atFinish, f.at, wall); phase != JournalApplied {
				t.Fatalf("crash after the save reads as %s: %s", phase, detail)
			}
			for _, row := range f.j.atFinish.Blocked {
				if row.ActionID != "" {
					t.Fatalf("a journal ID claims the row for the ledger: %+v", row)
				}
			}
		})
	}
}

func rejectBatch(errno syscall.Errno) func([]netlink.Message) ([]netlink.Message, error) {
	return func(req []netlink.Message) ([]netlink.Message, error) { return nltest.Error(int(errno), req) }
}

func TestJournalKernelFailure(t *testing.T) {
	for _, tc := range journalCases {
		if !tc.kernel {
			continue
		}
		for _, kind := range []struct {
			name, phase string
			answer      func([]netlink.Message) ([]netlink.Message, error)
		}{
			{"rejected", JournalFailed, rejectBatch(syscall.EPERM)},
			{"silent", JournalUnknown, func([]netlink.Message) ([]netlink.Message, error) { return nil, os.ErrDeadlineExceeded }},
		} {
			t.Run(tc.name+"/"+kind.name, func(t *testing.T) {
				f := newJournalFixture(t)
				f.answer = kind.answer
				if err := tc.call(f.e); err == nil || errors.Is(err, ErrActionAuditPending) {
					t.Fatalf("err = %v", err)
				}
				if rec := f.j.last(t); rec.Phase != kind.phase || rec.Detail == "" {
					t.Fatalf("outcome = %s: %s", rec.Phase, rec.Detail)
				}
				if tc.changed(f.j.saved()) {
					t.Fatal("the failed change stayed in state.json")
				}
			})
		}
	}
}

// The first answer is a rejection the engine retries. Losing the second
// answer leaves the outcome open.
func TestJournalLostRetryIsUnclear(t *testing.T) {
	for _, tc := range journalCases {
		if !slices.Contains([]string{"allow", "remove allow", "operator block"}, tc.name) {
			continue
		}
		f := newJournalFixture(t)
		if tc.name == "operator block" {
			f.e.liveBlockLookup = func(*nftables.Set, []byte) (bool, error) { return true, nil }
		}
		sends := 0
		f.answer = func(req []netlink.Message) ([]netlink.Message, error) {
			if sends++; sends == 1 {
				return nltest.Error(int(syscall.ENOENT), req)
			}
			return nil, os.ErrDeadlineExceeded
		}
		if err := tc.call(f.e); err == nil {
			t.Fatalf("%s: a lost answer reported success", tc.name)
		}
		if rec := f.j.last(t); sends != 2 || rec.Phase != JournalUnknown {
			t.Fatalf("%s: %d sends, outcome %s", tc.name, sends, rec.Phase)
		}
	}
}

func TestJournalStateRestoreFailureIsUnclear(t *testing.T) {
	f := newJournalFixture(t)
	f.answer = rejectBatch(syscall.EPERM)
	f.beforeSend = func() {
		// Replacing the file with a folder makes the restore fail for root too.
		if err := os.Remove(f.j.path); err != nil {
			t.Error(err)
		}
		if err := os.MkdirAll(filepath.Join(f.j.path, "x"), 0o700); err != nil {
			t.Error(err)
		}
	}
	f.j.finishErr = errors.New("not read back here")
	if err := f.e.BlockIPForce(journalFree, "abuse", SourceCLI, 0); err == nil || errors.Is(err, ErrActionAuditPending) {
		t.Fatalf("err = %v", err)
	}
	if rec := f.j.last(t); rec.Phase != JournalPlanned {
		t.Fatalf("phase = %s", rec.Phase)
	}
}

func TestJournalUnavailable(t *testing.T) {
	automatic := map[string]bool{"automatic block": true, "mail spray": true, "longer block": true, "automatic range": true}
	for name, attach := range map[string]func(*journalFixture){
		"not opened": func(f *journalFixture) { f.e.AttachJournal(nil) },
		"disk full":  func(f *journalFixture) { f.j.beginErr = syscall.ENOSPC },
	} {
		for _, tc := range journalCases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				f := newJournalFixture(t)
				attach(f)
				err := tc.call(f.e)
				if f.e.JournalError() == nil {
					t.Fatal("the fault is not reported")
				}
				if automatic[tc.name] {
					if !errors.Is(err, ErrJournalUnavailable) || f.sends != 0 || tc.changed(f.j.saved()) {
						t.Fatalf("err = %v, %d sends", err, f.sends)
					}
					return
				}
				if err != nil || !tc.changed(f.j.saved()) || tc.kernel != (f.sends > 0) {
					t.Fatalf("err = %v, %d sends", err, f.sends)
				}
				if len(f.sink.records) != 1 || f.sink.records[0].Result != actionlog.Applied || f.sink.records[0].ActionID != "" {
					t.Fatalf("action log = %+v", f.sink.records)
				}
			})
		}
	}
}

func TestJournalFaultLeavesTheLedgerAlone(t *testing.T) {
	f := newJournalFixture(t)
	f.e.AttachJournal(nil)
	if _, err := f.e.CheckBlockBatch([]BlockMember{f.member("act_1", journalFree)}); err != nil {
		t.Fatal(err)
	}
	f.reply = nil
	f.onFlush = func() { f.live[journalFree] = time.Hour }
	got, err := f.e.ApplyBlockBatch([]BlockMember{f.member("act_1", journalFree)})
	if err != nil || len(got) != 1 {
		t.Fatalf("ledger batch: %+v, %v", got, err)
	}
	if len(f.j.order) != 0 || !hasBlock(f.j.saved(), journalFree) {
		t.Fatalf("journaled %v, rows %+v", f.j.order, f.j.saved().Blocked)
	}
}

// The change is live, so a lost outcome or audit is a warning, not a failure.
func TestJournalOutcomeAndAuditFaults(t *testing.T) {
	for name, fault := range map[string]func(*journalFixture){
		"outcome": func(f *journalFixture) { f.j.finishErr = errors.New("disk") },
		"audit":   func(f *journalFixture) { f.sink.err = errors.New("disk") },
		"ack":     func(f *journalFixture) { f.j.ackErr = errors.New("disk") },
	} {
		for _, tc := range journalCases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				f := newJournalFixture(t)
				released := 0
				f.e.SetOperatorReleaseHook(func(string, ReleaseKind) { released++ })
				fault(f)
				if err := tc.call(f.e); !errors.Is(err, ErrActionAuditPending) {
					t.Fatalf("err = %v", err)
				}
				if !tc.changed(f.j.saved()) {
					t.Fatal("the change was lost")
				}
				rec := f.j.last(t)
				if name == "outcome" && rec.Phase != JournalPlanned || name != "outcome" && (rec.Phase != JournalApplied || !rec.AuditPending) {
					t.Fatalf("record = %+v", rec)
				}
				if want := slices.Contains([]string{"unblock", "allow", "temp_allow", "flush"}, tc.operation); want != (released == 1) {
					t.Fatalf("release hook ran %d times", released)
				}
			})
		}
	}
}

func auditLines(t *testing.T, e *Engine) []AuditEntry {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(e.statePath, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []AuditEntry
	for line := range strings.Lines(string(raw)) {
		var entry AuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		out = append(out, entry)
	}
	return out
}

// Both logs say the same with and without a journal, once each; the journal
// only adds the action ID.
func TestJournalKeepsTheAuditText(t *testing.T) {
	type line struct {
		Op, Action, Target, Reason, Error, Detail, Finding string
		Actor                                              actionlog.Actor
		Result                                             actionlog.Result
	}
	run := func(t *testing.T, tc journalCase, journal, fail bool) (log []line, file []string) {
		f := newJournalFixture(t)
		if !journal {
			f.e.journalOn = false
		}
		if fail {
			f.answer = rejectBatch(syscall.EPERM)
		}
		if err := tc.call(f.e); (err != nil) != fail {
			t.Fatalf("err = %v", err)
		}
		for _, r := range f.sink.records {
			if (r.ActionID != "") != journal {
				t.Fatalf("action ID %q with journal %v", r.ActionID, journal)
			}
			log = append(log, line{r.Op, r.Action, r.Target, r.Reason, r.Error, r.ActorDetail, r.FindingID, r.Actor, r.Result})
		}
		if !fail {
			for _, a := range auditLines(t, f.e) {
				file = append(file, fmt.Sprintf("%s|%s|%s|%s|%s", a.Action, a.IP, a.Reason, a.Source, a.Duration))
			}
		}
		return log, file
	}
	cases := slices.Concat(journalCases, []journalCase{
		{name: "mapped operator block", kernel: true, call: func(e *Engine) error {
			return e.BlockIPForce("::ffff:"+journalFree, "operator", SourceCLI, time.Hour+time.Microsecond)
		}},
		{name: "automatic block with a reason naming the CLI", kernel: true, call: func(e *Engine) error {
			return e.BlockIP(journalFree, "via CLI", time.Hour)
		}},
		{name: "promotion via CLI", kernel: true, call: func(e *Engine) error {
			return e.PromoteToPermanentBlock(journalBlocked, "via CLI")
		}},
		{name: "operator retry of a permanent range", kernel: true, call: func(e *Engine) error {
			return e.BlockSubnet("198.51.100.64/28", "operator", time.Hour)
		}},
		{name: "range with request metadata", kernel: true, call: func(e *Engine) error {
			return e.BlockSubnetRequest(ActionRequest{Target: journalRange, Source: SourceCLI, Actor: string(actionlog.Daemon), ActorDetail: "operator"}, nil)
		}},
		{name: "block with request metadata", kernel: true, call: func(e *Engine) error {
			_, err := e.BlockIPRequest(ActionRequest{Target: journalFree, Source: SourceWebUI, ActorDetail: "operator"}, nil)
			return err
		}},
		{name: "whitelist", kernel: true, call: func(e *Engine) error {
			return e.AllowIP(journalFree, "office", SourceWhitelist)
		}},
		{name: "inferred whitelist", kernel: true, call: func(e *Engine) error {
			return e.AllowIP(journalFree, "whitelist", "")
		}},
	})
	for _, tc := range cases {
		for _, fail := range []bool{false, true} {
			if fail && !tc.kernel {
				continue
			}
			t.Run(fmt.Sprintf("%s/failed=%v", tc.name, fail), func(t *testing.T) {
				wantLog, wantFile := run(t, tc, false, fail)
				gotLog, gotFile := run(t, tc, true, fail)
				if len(gotLog) != 1 || !slices.Equal(gotLog, wantLog) {
					t.Errorf("action log\n got %+v\nwant %+v", gotLog, wantLog)
				}
				if !slices.Equal(gotFile, wantFile) {
					t.Errorf("audit file\n got %v\nwant %v", gotFile, wantFile)
				}
			})
		}
	}
}

func TestJournalRecordsAnEvictedBlock(t *testing.T) {
	f := newJournalFixture(t)
	f.e.cfg.DenyTempIPLimit = 1
	if err := f.e.BlockIPForce(journalFree, "abuse", SourceCLI, time.Hour); err != nil {
		t.Fatal(err)
	}
	rec := f.j.last(t)
	if rec.Evicted != journalBlocked || len(rec.Before.Blocked) != 1 || rec.Before.Blocked[0].IP != journalBlocked {
		t.Fatalf("record = %+v", rec)
	}
	var actions []string
	for _, r := range f.sink.records {
		actions = append(actions, r.Action+" "+r.Target)
	}
	slices.Sort(actions)
	if want := []string{"block " + journalFree, "evict_temp " + journalBlocked}; !slices.Equal(actions, want) {
		t.Fatalf("action log = %v, want %v", actions, want)
	}
	if got := auditLines(t, f.e); len(got) != 2 {
		t.Fatalf("audit file = %+v", got)
	}
}

func TestJournalKeepsAutomaticRequestSource(t *testing.T) {
	f := newJournalFixture(t)
	req := ActionRequest{
		ID: "act_request", Operation: "block", Target: journalFree,
		Source: "scan", Actor: string(actionlog.Daemon), Reason: "automatic", Automatic: true,
		FindingID: "f1", IncidentID: "i1", TTL: time.Minute,
	}
	if outcome, err := f.e.BlockIPRequest(req, nil); err != nil || outcome != BlockOutcomeLive {
		t.Fatalf("outcome %v, error %v", outcome, err)
	}
	rec := f.j.last(t)
	if rec.Request != req {
		t.Fatalf("recorded request %+v, want %+v", rec.Request, req)
	}
	row, ok := blockedStateEntry(f.j.saved(), req.Target)
	entries := auditLines(t, f.e)
	if !ok || row.Source != SourceAutoResponse || row.ActionID != "" || len(entries) != 1 || entries[0].Source != row.Source {
		t.Fatalf("saved row %+v, audit entries %+v", row, entries)
	}
	if len(f.sink.records) != 1 || f.sink.records[0].ActionID != req.ID || f.sink.records[0].FindingID != req.FindingID ||
		f.sink.records[0].IncidentID != req.IncidentID || f.sink.records[0].Op != "respond.block_ip" {
		t.Fatalf("actions %+v", f.sink.records)
	}
}

// Rows the save adds on its own must not make a good change look replaced.
func TestJournalAfterMatchesWrittenState(t *testing.T) {
	f := newJournalFixture(t)
	writeEngineStateFile(t, f.e.statePath, FirewallState{
		Blocked: []BlockedEntry{{IP: "::ffff:" + journalBlocked, Reason: "old", BlockedAt: f.at}},
		Allowed: []AllowedEntry{{IP: journalFree, Reason: "ended", Source: SourceWebUI, ExpiresAt: time.Now().Add(-time.Hour)}},
	})
	if err := f.e.AllowIP(journalFree, "office", SourceCLI); err != nil {
		t.Fatal(err)
	}
	rec := f.j.last(t)
	if len(rec.After.Allowed) != 2 {
		t.Fatalf("after = %+v", rec.After)
	}
	if phase, detail := rec.verdict(f.j.saved(), f.at, time.Now()); phase != JournalApplied {
		t.Fatalf("verdict = %s: %s", phase, detail)
	}
}

func TestJournalSkipsRefusedAndExpired(t *testing.T) {
	f := newJournalFixture(t)
	if err := f.e.BlockIPForce("198.51.100.1", "infra", SourceCLI, 0); !errors.Is(err, ErrIPProtected) {
		t.Fatalf("err = %v", err)
	}
	f.e.SetDryRunEnabledFunc(func() bool { return true })
	if got, err := f.e.BlockIPOutcome(journalFree, "scan", time.Hour); err != nil || got != BlockOutcomeDryRun {
		t.Fatalf("dry run = %v, %v", got, err)
	}
	if len(f.sink.records) != 2 || f.j.calls != 0 {
		t.Fatalf("log %+v, journal %v", f.sink.records, f.j.order)
	}
	writeEngineStateFile(t, f.e.statePath, FirewallState{
		Allowed:    []AllowedEntry{{IP: journalFree, Source: SourceCLI, ExpiresAt: time.Now().Add(-time.Hour)}},
		BlockedNet: []SubnetEntry{{CIDR: journalRange, Source: SourceCLI, ExpiresAt: f.at.Add(-time.Hour)}},
	})
	if n := f.e.CleanExpiredAllows(); n != 1 || f.j.calls != 0 {
		t.Fatalf("cleaned %d allows, %d journal calls", n, f.j.calls)
	}
	if n := f.e.CleanExpiredSubnets(); n != 1 || f.j.calls != 0 {
		t.Fatalf("cleaned %d subnets, %d journal calls", n, f.j.calls)
	}
}

func TestJournalApply(t *testing.T) {
	dir := t.TempDir()
	writeEngineStateFile(t, dir, FirewallState{Blocked: []BlockedEntry{{IP: journalBlocked, Reason: "old"}}})
	e, _ := stateAsideEngine(t, dir)
	j := &memJournal{path: filepath.Join(dir, "state.json"), records: map[string]*JournalRecord{}, ackErr: errors.New("disk")}
	sink := &durableSink{}
	actionlog.SetSink(sink, "test")
	t.Cleanup(func() { actionlog.SetSink(nil, "") })
	e.AttachJournal(j)
	// An audit still due must not fail a firewall start.
	log := captureStderr(t, func() {
		if err := e.Apply(); err != nil {
			t.Fatal(err)
		}
	})
	if !errors.Is(e.JournalError(), j.ackErr) || strings.Count(log, "disk") != 1 || len(sink.records) != 1 {
		t.Fatalf("journal fault %v, warning %q, action log %+v", e.JournalError(), log, sink.records)
	}
	if rec := j.last(t); rec.Request.Operation != "apply" || rec.Phase != JournalApplied || !rec.AuditPending ||
		rec.Summary == nil || rec.Summary.Count != 1 || sink.records[0].ActionID != rec.Request.ID {
		t.Fatalf("record = %+v", rec)
	}
	e.conn = nftConnReturningErr(t, syscall.EPERM)
	if err := e.Apply(); err == nil {
		t.Fatal("a rejected apply reported success")
	}
	if rec := j.last(t); rec.Phase != JournalFailed {
		t.Fatalf("rejected apply = %+v", rec)
	}
	e.AttachJournal(nil)
	e, _ = stateAsideEngine(t, dir)
	e.AttachJournal(nil)
	if err := e.Apply(); err != nil {
		t.Fatalf("a missing journal stopped the firewall: %v", err)
	}
}

func TestJournalRestoreRuleset(t *testing.T) {
	source, captured := gateTestEngine(t, gateTestConfig(false, true))
	restored := applyCaptured(t, source, captured)
	f := newJournalFixture(t)
	if restoreErr, _ := f.e.RestoreRuleset("", func() error { return errors.New("no answer") }); restoreErr == nil {
		t.Fatal("a failed restore reported success")
	}
	if rec := f.j.last(t); rec.Request.Operation != "restore_ruleset" || rec.Phase != JournalUnknown {
		t.Fatalf("record = %+v", rec)
	}
	f.e.conn = chainListing(t, restored, nil)
	f.e.readRuleset = func() (string, error) { return "restored", nil }
	f.j.ackErr = syscall.ENOSPC
	restoreErr, monitorErr := f.e.RestoreRuleset("restored", func() error {
		if rec := f.j.last(t); rec.Phase != JournalPlanned || rec.Summary == nil || rec.Summary.Count != 1 {
			t.Fatalf("missing intent before rollback: %+v", rec)
		}
		return nil
	})
	if restoreErr != nil || monitorErr != nil || f.e.AppliedRuleset() != "restored" || !errors.Is(f.e.JournalError(), syscall.ENOSPC) {
		t.Fatalf("restore %v, monitoring %v, baseline %q, journal %v", restoreErr, monitorErr, f.e.AppliedRuleset(), f.e.JournalError())
	}
	if rec := f.j.last(t); rec.Phase != JournalApplied || !rec.AuditPending || len(f.sink.records) != 0 {
		t.Fatalf("rollback = %+v, actions %+v", rec, f.sink.records)
	}
	assertNoMutationAudit(t, f.e.statePath)
}

// On a fresh boot, Apply installs the base rules even if it cannot keep
// the unreadable file safe. The startup error is not a kernel rejection.
func TestJournalBaseRulesInstalledDespiteStartupError(t *testing.T) {
	e, sent := stateAsideEngine(t, t.TempDir())
	e.listTables = func() ([]*nftables.Table, error) { return nil, nil }
	e.syncStateAside = func(string) error { return syscall.EIO }
	j := &memJournal{path: filepath.Join(e.statePath, "state.json"), records: map[string]*JournalRecord{}}
	sink := &durableSink{}
	actionlog.SetSink(sink, "test")
	t.Cleanup(func() { actionlog.SetSink(nil, "") })
	e.AttachJournal(j)
	if err := os.WriteFile(j.path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(); !errors.Is(err, ErrStateNotKeptAside) || len(*sent) == 0 {
		t.Fatalf("apply = %v, sent %d messages", err, len(*sent))
	}
	if rec := j.last(t); rec.Phase != JournalUnknown || rec.Detail == "" || rec.AuditPending ||
		len(sink.records) != 1 || sink.records[0].Error != rec.Detail || sink.records[0].ActionID != rec.Request.ID {
		t.Fatalf("base install = %+v, actions %+v", rec, sink.records)
	}
}

func TestJournalInterruptedApply(t *testing.T) {
	f := newJournalFixture(t)
	stop := errors.New("interrupted during table lookup")
	f.e.listTables = func() ([]*nftables.Table, error) { panic(stop) }
	func() {
		defer func() {
			if got := recover(); got != stop {
				t.Fatalf("interruption = %v", got)
			}
		}()
		_ = f.e.Apply()
	}()
	rec := f.j.last(t)
	if f.e.applying != nil || rec.Phase != JournalPlanned || f.sends != 0 || len(f.sink.records) != 0 {
		t.Fatalf("still applying %t, phase %s, %d sends, actions %+v", f.e.applying != nil, rec.Phase, f.sends, f.sink.records)
	}
}
