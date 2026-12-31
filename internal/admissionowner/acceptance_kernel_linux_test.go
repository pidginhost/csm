//go:build linux && nftkernel

package admissionowner

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/verdict"
)

// kernelNamespace moves the test goroutine's thread into a new network
// namespace until the test ends and returns a handle on it.
func kernelNamespace(t *testing.T) int {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("kernel firewall tests require root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("kernel firewall tests require nft")
	}
	runtime.LockOSThread()
	orig, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	if err = unix.Unshare(unix.CLONE_NEWNET); err != nil {
		_ = unix.Close(orig)
		runtime.UnlockOSThread()
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			t.Skip("kernel firewall tests require CAP_SYS_ADMIN")
		}
		t.Fatalf("kernel firewall tests require CAP_SYS_ADMIN and CAP_NET_ADMIN: %v", err)
	}
	t.Cleanup(func() {
		restoreErr := unix.Setns(orig, unix.CLONE_NEWNET)
		_ = unix.Close(orig)
		if restoreErr != nil {
			// Keep the thread locked so the runtime discards it instead of
			// scheduling unrelated work inside the test namespace.
			t.Fatalf("restore network namespace: %v", restoreErr)
		}
		runtime.UnlockOSThread()
	})
	ns, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(ns) })
	conn, err := nftables.New(nftables.WithNetNSFd(ns))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.ListTables(); errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		t.Skip("kernel firewall tests require CAP_NET_ADMIN")
	} else if err != nil {
		t.Fatal(err)
	}
	return ns
}

// enterNamespace moves the owner goroutine into ns for the rest of its
// life: the engine dials netlink on the calling thread, and the owner
// makes every engine call. The goroutine stays locked to its thread, which
// the runtime discards once the owner stops.
func enterNamespace(t *testing.T, o *Owner, ns int) {
	t.Helper()
	if err := o.do(func() error {
		runtime.LockOSThread()
		return unix.Setns(ns, unix.CLONE_NEWNET)
	}); err != nil {
		t.Fatal(err)
	}
}

// A fatal assertion must still restore the test thread's namespace. Run
// that assertion in a child so its expected failure cannot fail this test.
func TestKernelNamespaceCleanupAfterFailure(t *testing.T) {
	const marker = "CSM_TEST_NAMESPACE_FAILURE"
	const restored = "test namespace restored after failure"
	if os.Getenv(marker) == "1" {
		before, err := os.Readlink("/proc/thread-self/ns/net")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			after, err := os.Readlink("/proc/thread-self/ns/net")
			if err != nil || after != before {
				t.Errorf("namespace cleanup: %q -> %q, %v", before, after, err)
				return
			}
			t.Log(restored)
		})
		kernelNamespace(t)
		t.Fatal("injected failure inside the network namespace")
	}
	// Check prerequisites before expecting the child's intentional failure.
	kernelNamespace(t)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestKernelNamespaceCleanupAfterFailure$", "-test.v")
	cmd.Env = append(os.Environ(), marker+"=1")
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || ctx.Err() != nil ||
		!strings.Contains(string(output), restored) || !strings.Contains(string(output), "injected failure inside the network namespace") {
		t.Fatalf("namespace failure test: %v\n%s", err, output)
	}
}

// kernelEngine is the real engine with each call the owner makes counted.
type kernelEngine struct {
	*firewall.Engine
	mu    sync.Mutex
	calls map[string]int
	// killApply stops the turn when the next batch returns from the
	// engine, as a process killed after the kernel write and before the
	// ledger records the outcome would stop.
	killApply bool
}

func (k *kernelEngine) count(name string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls[name]++
}

func (k *kernelEngine) counted() map[string]int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return maps.Clone(k.calls)
}

func (k *kernelEngine) CheckBlockBatchEffects(m []firewall.BlockMember) ([]firewall.BlockCheck, error) {
	k.count("CheckBlockBatchEffects")
	return k.Engine.CheckBlockBatchEffects(m)
}

func (k *kernelEngine) RetireBlockActions(a []firewall.BlockAction) ([]bool, error) {
	k.count("RetireBlockActions")
	return k.Engine.RetireBlockActions(a)
}

func (k *kernelEngine) BlockAdmissionSnapshot(m []firewall.BlockMember, shadow []string) (firewall.BlockAdmission, error) {
	k.count("BlockAdmissionSnapshot")
	return k.Engine.BlockAdmissionSnapshot(m, shadow)
}

func (k *kernelEngine) ApplyBlockBatch(m []firewall.BlockMember) ([]firewall.BlockResult, error) {
	k.count("ApplyBlockBatch")
	r, err := k.Engine.ApplyBlockBatch(m)
	k.mu.Lock()
	kill := k.killApply
	k.killApply = false
	k.mu.Unlock()
	if kill {
		panic(killPoint{})
	}
	return r, err
}

func (k *kernelEngine) LeaseNow() time.Time {
	k.count("LeaseNow")
	return k.Engine.LeaseNow()
}

func (k *kernelEngine) MarkBlockActionsUnverified(a []string) (int, error) {
	k.count("MarkBlockActionsUnverified")
	return k.Engine.MarkBlockActionsUnverified(a)
}

func (k *kernelEngine) ProbeBlockState() error {
	k.count("ProbeBlockState")
	return k.Engine.ProbeBlockState()
}

// kernelElement is one set element as read: its configured timeout and,
// when timed, its absolute expiry.
type kernelElement struct {
	timeout time.Duration
	expires time.Time
}

// firewallView is the firewall state file and the namespace's ruleset:
// tables, chains, sets and rules, and every set's elements by key.
type firewallView struct {
	state    []byte
	tables   []*nftables.Table
	chains   []*nftables.Chain
	sets     map[string]*nftables.Set
	rules    map[string][]*nftables.Rule
	elements map[string]map[string]kernelElement
}

// readFirewall reads the state file under dir and the ruleset of the test
// thread's namespace. Rule counters are traffic, not configuration, and
// are left out.
func readFirewall(t *testing.T, dir string) firewallView {
	t.Helper()
	v := firewallView{sets: map[string]*nftables.Set{}, rules: map[string][]*nftables.Rule{}, elements: map[string]map[string]kernelElement{}}
	var err error
	if v.state, err = os.ReadFile(filepath.Join(dir, "firewall", "state.json")); err != nil {
		t.Fatal(err)
	}
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	if v.tables, err = conn.ListTables(); err != nil {
		t.Fatal(err)
	}
	if v.chains, err = conn.ListChains(); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.chains {
		rules, err := conn.GetRules(c.Table, c)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			for i, e := range r.Exprs {
				if _, ok := e.(*expr.Counter); ok {
					r.Exprs[i] = &expr.Counter{}
				}
			}
		}
		v.rules[c.Table.Name+"/"+c.Name] = rules
	}
	for _, table := range v.tables {
		sets, err := conn.GetSets(table)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range sets {
			name := table.Name + "/" + s.Name
			v.sets[name] = s
			read := time.Now()
			elements, err := conn.GetSetElements(s)
			if err != nil {
				t.Fatal(err)
			}
			byKey := map[string]kernelElement{}
			for _, el := range elements {
				key := fmt.Sprintf("%s-%s-%t-%s-%v-%q", hex.EncodeToString(el.Key), hex.EncodeToString(el.KeyEnd), el.IntervalEnd, hex.EncodeToString(el.Val), el.VerdictData, el.Comment)
				e := kernelElement{timeout: el.Timeout}
				if el.Expires > 0 {
					e.expires = read.Add(el.Expires)
				}
				byKey[key] = e
			}
			v.elements[name] = byKey
		}
	}
	return v
}

// sameFirewall fails t unless after holds before's state file byte for
// byte, its ruleset, and every element with the same timeout and an
// absolute expiry within the engine's readback slack.
func sameFirewall(t *testing.T, before, after firewallView) {
	t.Helper()
	if !bytes.Equal(before.state, after.state) {
		t.Errorf("the state file changed:\n%s\n->\n%s", before.state, after.state)
	}
	if !reflect.DeepEqual(before.tables, after.tables) || !reflect.DeepEqual(before.chains, after.chains) ||
		!reflect.DeepEqual(before.sets, after.sets) || !reflect.DeepEqual(before.rules, after.rules) {
		t.Error("the ruleset changed")
	}
	for name, was := range before.elements {
		now := after.elements[name]
		if len(now) != len(was) {
			t.Errorf("set %s holds %d elements, held %d", name, len(now), len(was))
		}
		for key, e := range was {
			n, ok := now[key]
			switch {
			case !ok:
				t.Errorf("set %s lost %s", name, key)
			case n.timeout != e.timeout || n.expires.IsZero() != e.expires.IsZero() ||
				!firewall.CoversExpiry(n.expires, e.expires) || !firewall.CoversExpiry(e.expires, n.expires):
				t.Errorf("set %s element %s: timeout %v expiring %v, was %v expiring %v", name, key, n.timeout, n.expires, e.timeout, e.expires)
			}
		}
	}
}

// A dry run against a healthy engine in an isolated network
// namespace, with no pending recovery, asks the panel and forecasts, and
// changes nothing it enforces. Its selections cover both address
// families, a panel allow and a failed call, real covering blocks of both
// families, a promotion and repeats the forecast already holds. The owner
// only reads the engine's lease clock and admission snapshot. The saved
// rows, checkpoint and copy stay unchanged, and the kernel keeps its rules
// and set elements, each with its timeout and absolute expiry.
func TestKernelDryRunLeavesTheFirewallUnchanged(t *testing.T) {
	ns := kernelNamespace(t)
	dir := t.TempDir()
	e, db := firewallEngine(t, &firewall.FirewallConfig{Enabled: true, IPv6: true}, dir)
	boot := time.Now()
	e.SetBootClock(func() (string, time.Duration, error) { return "boot", time.Since(boot), nil })
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	for ip, ttl := range map[string]time.Duration{"198.51.100.9": 0, "2001:db8::99": 48 * time.Hour, "198.51.100.11": time.Hour} {
		if err := e.BlockIPForce(ip, "manual", "", ttl); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.BlockSubnet("203.0.113.0/24", "manual", time.Hour); err != nil {
		t.Fatal(err)
	}
	engine := &kernelEngine{Engine: e, calls: map[string]int{}}
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	panel := newFakePanel("block")
	panel.answer = func(ip string) (verdict.Response, error) {
		switch ip {
		case "192.0.2.30":
			return verdict.Response{Verdict: "allow"}, nil
		case "192.0.2.31":
			return answerError(ip)
		}
		return verdict.Response{Verdict: "block"}, nil
	}
	opts := previewOptions(f)
	opts.Blocks = func() BlockEngine { return engine }
	r := &policyReader{p: dryVerdictPolicy(1, panel)}
	opts.Policy = r.read
	o := f.start(opts)
	enterNamespace(t, o, ns)
	heldMono(t, o)
	before := readFirewall(t, dir)
	rows, revision, err := db.ReadFirewallState()
	if err != nil || len(rows.Blocked) != 3 || len(rows.BlockedNet) != 1 {
		t.Fatalf("reading the seeded firewall at revision %d: %v", revision, err)
	}
	clock, err := db.ReadLeaseCheckpoint()
	if err != nil || clock == nil {
		t.Fatalf("reading the seeded lease checkpoint: %v", err)
	}

	ids := map[string]admission.CandidateID{}
	for _, addr := range []string{"192.0.2.10", "2001:db8::10", "192.0.2.30", "192.0.2.31", "198.51.100.9", "2001:db8::99"} {
		ids[addr] = observe(t, o, p, f, addr, "offset=1")
	}
	ids["promote"], _ = queuedKind(t, o, p, f.host, admission.SeverityHigh, "192.0.2.40", admission.KindPromote)
	turn(t, o)
	readyAnswers(t, o, 4)
	turn(t, o)
	f.host.advance(time.Second)
	// The engine's lease clock is real time, and durable writes on a loaded
	// host can pass its one-second readback slack between turns. Repeats
	// under a shorter lifetime stay covered by the forecast blocks; the wait
	// keeps the test on that slow path.
	shorter := dryVerdictPolicy(2, panel)
	shorter.Expiry = func(admission.Candidate) time.Duration { return time.Hour }
	r.publish(shorter)
	time.Sleep(1500 * time.Millisecond)
	for _, addr := range []string{"192.0.2.10", "2001:db8::10"} {
		ids[addr+" repeat"] = observe(t, o, p, f, addr, "offset=2")
	}
	turn(t, o)
	after := readFirewall(t, dir)
	if got, rev, err := db.ReadFirewallState(); err != nil || rev != revision || !reflect.DeepEqual(got, rows) {
		t.Errorf("dry run changed the saved rows from revision %d to %d: %v", revision, rev, err)
	}
	if got, err := db.ReadLeaseCheckpoint(); err != nil || !reflect.DeepEqual(got, clock) {
		t.Errorf("dry run changed the saved clock from %+v to %+v: %v", clock, got, err)
	}

	for name, id := range ids {
		c := candidate(t, o, id)
		want := admission.StateDryRun
		if name == "192.0.2.30" {
			want = admission.StateRefused
		}
		if c.State != want || c.Attempts != 0 {
			t.Errorf("%s pick = %+v", name, c)
		}
	}
	fc := forecastOf(t, o)
	var want [admission.PredictionSlots]uint64
	want[admission.PredictCapacityAdmit], want[admission.PredictExistingActual] = 3, 2
	want[admission.PredictExistingShadow], want[admission.PredictNotModelled] = 2, 1
	if fc == nil || fc.picks != want || len(fc.entries) != 3 {
		t.Fatalf("forecast = %+v, want picks %v", fc, want)
	}
	if asked, _, _, _ := panel.state(); len(asked) != 4 {
		t.Errorf("asked %v", asked)
	}
	if s := verdictState(t, o); s.AllowEndings != 1 || s.Failed != 1 {
		t.Errorf("verdict status = %+v", s)
	}
	calls := engine.counted()
	if calls["BlockAdmissionSnapshot"] == 0 || calls["LeaseNow"] == 0 {
		t.Errorf("the forecast did not read the engine: %v", calls)
	}
	delete(calls, "BlockAdmissionSnapshot")
	delete(calls, "LeaseNow")
	if len(calls) != 0 {
		t.Errorf("a dry run made engine calls %v", calls)
	}
	if used := liveUsed(t, o); used != 0 {
		t.Errorf("a dry run charged %d live units", used)
	}
	sameFirewall(t, before, after)
}

// blockedElements counts the elements of the namespace's blocked sets of
// both families.
func blockedElements(t *testing.T, dir string) int {
	t.Helper()
	v := readFirewall(t, dir)
	n := 0
	for name, els := range v.elements {
		if strings.HasSuffix(name, "/blocked_ips") || strings.HasSuffix(name, "/blocked_ips6") {
			n += len(els)
		}
	}
	return n
}

// An owner that executes on a real engine and ledger starts live at its
// first turn and applies block picks of both families. Killed once the
// kernel holds a batch and before the ledger records it, it restarts on
// the same ledger without a second live start: the batch's members are
// unknown outcomes that hold their addresses, nothing is sent to the
// engine again, and once their lifetime has passed the kernel has dropped
// them and they retire.
func TestKernelLiveOwnerConvergesAfterAKillInsideTheEngine(t *testing.T) {
	ns := kernelNamespace(t)
	dir := t.TempDir()
	e, _ := firewallEngine(t, &firewall.FirewallConfig{Enabled: true, IPv6: true}, dir)
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	engine := &kernelEngine{Engine: e, calls: map[string]int{}}
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	f.host.set(func(h *fakeHost) { h.wall = time.Now() })
	const lifetime = 5 * time.Second
	policy := validPolicy(1)
	policy.Expiry = func(admission.Candidate) time.Duration { return lifetime }
	policy.BlockExpiry = lifetime
	opts := previewOptions(f)
	opts.Expiry = policy.Expiry
	opts.BlockExpiry = func() time.Duration { return lifetime }
	opts.Blocks = func() BlockEngine { return engine }
	opts.Policy = func() ExecutionPolicy { return policy }
	starts := 0
	swapStartLive(t, func(l *store.AdmissionLedger, h admission.LegacyHandover) error {
		starts++
		return l.StartLive(h)
	})
	o := f.start(opts)
	enterNamespace(t, o, ns)
	mono := heldMono(t, o)
	if !liveStarted(t, o) || starts != 1 {
		t.Fatalf("live start ran %d times, started %t", starts, liveStarted(t, o))
	}
	first := observe(t, o, p, f, "192.0.2.10", "offset=1")
	turn(t, o)
	if c := candidate(t, o, first); c.State != admission.StateVerified {
		t.Fatalf("live pick on the real engine = %+v", c)
	}
	if n := blockedElements(t, dir); n != 1 {
		t.Fatalf("the kernel holds %d blocked elements, want the verified one", n)
	}

	var killed []admission.CandidateID
	for _, addr := range []string{"192.0.2.20", "2001:db8::20"} {
		killed = append(killed, observe(t, o, p, f, addr, "offset=2"))
	}
	mono.advance(batchEvery)
	engine.mu.Lock()
	engine.killApply = true
	engine.mu.Unlock()
	crash(t, o, o.turn)
	if n := blockedElements(t, dir); n != 3 {
		t.Fatalf("the kernel holds %d blocked elements after the kill, want 3", n)
	}
	applied := engine.counted()["ApplyBlockBatch"]

	o = f.start(opts)
	enterNamespace(t, o, ns)
	mono = heldMono(t, o)
	if starts != 1 {
		t.Fatalf("the restart ran the live start again: %d starts", starts)
	}
	for _, id := range killed {
		c := candidate(t, o, id)
		if a := attemptOf(t, o, c); c.State != admission.StateUnknown || a.State != admission.StateUnknown || a.Retired {
			t.Fatalf("killed pick after the restart = %+v, attempt %+v", c, a)
		}
	}
	submitObservation(t, o, p, "192.0.2.20", "offset=3", f.host.now())
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	for _, c := range queuedCandidates(t, o) {
		if c.Key.Target.Key() == "ip:192.0.2.20" {
			t.Fatalf("a held address was queued again: %+v", c)
		}
	}
	mono.advance(batchEvery)
	turn(t, o)
	if n := engine.counted()["ApplyBlockBatch"]; n != applied {
		t.Fatalf("the restart sent %d batches to the engine", n-applied)
	}

	// The kernel drops an element once its timeout passes; an unknown
	// attempt the engine still finds is asked about again a minute later.
	time.Sleep(lifetime)
	f.host.advance(lifetime)
	retired := func() bool {
		for _, id := range killed {
			if a := attemptOf(t, o, candidate(t, o, id)); !a.Retired {
				return false
			}
		}
		return true
	}
	for i := 0; i < 10 && !retired(); i++ {
		time.Sleep(time.Second)
		f.host.advance(time.Second)
		mono.advance(2 * retireRecheck)
		if err := o.do(o.deliverAudit); err != nil {
			t.Fatal(err)
		}
		if err := o.do(func() error { o.schedule(); return o.scheduleErr }); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range killed {
		c := candidate(t, o, id)
		if a := attemptOf(t, o, c); !a.Retired {
			t.Fatalf("killed pick past its lifetime = %+v, attempt %+v; retirement error %q", c, a, o.status().Owner.RetirementError)
		}
	}
	if n := blockedElements(t, dir); n != 0 {
		t.Fatalf("the kernel still holds %d blocked elements past their lifetime", n)
	}
}

// firewallEngine builds an engine on a database of its own below statePath.
func firewallEngine(t *testing.T, cfg *firewall.FirewallConfig, statePath string) (*firewall.Engine, *store.FirewallDB) {
	t.Helper()
	db, _, err := store.OpenFirewall(statePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	e, err := firewall.NewEngine(cfg, statePath, db)
	if err != nil {
		t.Fatal(err)
	}
	return e, db
}
