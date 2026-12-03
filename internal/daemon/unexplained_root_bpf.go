//go:build linux && bpf

package daemon

import (
	"cmp"
	"errors"
	"fmt"
	"io"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/pidginhost/csm/internal/bpf"
	bpfprog "github.com/pidginhost/csm/internal/daemon/unexplained_root_bpfprog"
	"github.com/pidginhost/csm/internal/kmitigation"
)

// Kernel tests override these.
var (
	unexplainedRootTestComm   [16]byte
	unexplainedRootMaxEntries = rootTableSize
	// The kernel test runner has a private PID namespace.
	unexplainedRootHostPIDNS = true
	// Called after arming, before the maps are frozen.
	unexplainedRootOnLoad func(*ebpf.Collection)
)

// root_ctl slots, as in _unexplained_root.bpf.c.
const (
	rootCtlArmed      uint32 = 0
	rootCtlSawKernel1 uint32 = 2
)

// Attach cleanup and credential tracking before fork starts recording children.
var unexplainedRootHooks = []struct {
	prog, target string
	tracepoint   bool
}{
	{bpfprog.UnexplainedRootProgCsmRootFree, "sched_process_free", true},
	{bpfprog.UnexplainedRootProgCsmRootExec, "security_bprm_committing_creds", false},
	{bpfprog.UnexplainedRootProgCsmRootAbort, "abort_creds", false},
	{bpfprog.UnexplainedRootProgCsmRootSetuid, "security_task_fix_setuid", false},
	{bpfprog.UnexplainedRootProgCsmRootCommit, "commit_creds", false},
	{bpfprog.UnexplainedRootProgCsmRootHelper, "security_bprm_check", false},
	{bpfprog.UnexplainedRootProgCsmRootExit, "sched_process_exit", true},
	{bpfprog.UnexplainedRootProgCsmRootFork, "sched_process_fork", true},
}

// startUnexplainedRootBPF loads the monitor, attaches its hooks, seeds the
// table from the running tasks and arms it. The hooks go first so a task
// created during the seed pass is still tracked. The reason is non-empty
// when the monitor runs with a caveat status should show.
func startUnexplainedRootBPF() (*kmitigation.Handle, string, error) {
	spec, err := bpfprog.LoadUnexplainedRoot()
	if err != nil {
		return nil, "", fmt.Errorf("load unexplained-root spec: %w", err)
	}
	size := unexplainedRootMaxEntries()
	spec.Maps[bpfprog.UnexplainedRootMapRootOk].MaxEntries = size
	spec.Maps[bpfprog.UnexplainedRootMapRootMiss].MaxEntries = size
	if err = spec.Variables[bpfprog.UnexplainedRootVarCsmTestComm].Set(unexplainedRootTestComm); err != nil {
		return nil, "", fmt.Errorf("set %s: %w", bpfprog.UnexplainedRootVarCsmTestComm, err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, "", fmt.Errorf("load unexplained-root: %w", err)
	}

	var links []link.Link
	fail := func(cause error) (*kmitigation.Handle, string, error) {
		for _, l := range links {
			_ = l.Close()
		}
		coll.Close()
		return nil, "", cause
	}
	for _, hook := range unexplainedRootHooks {
		var l link.Link
		if hook.tracepoint {
			l, err = link.AttachRawTracepoint(link.RawTracepointOptions{Name: hook.target, Program: coll.Programs[hook.prog]})
		} else {
			l, err = link.Kprobe(hook.target, coll.Programs[hook.prog], nil)
		}
		if err != nil {
			return fail(fmt.Errorf("attach %s to %s: %w", hook.prog, hook.target, err))
		}
		links = append(links, l)
	}

	if err = seedUnexplainedRoot(coll.Programs[bpfprog.UnexplainedRootProgCsmRootSeed]); err != nil {
		return fail(err)
	}
	ctl := coll.Maps[bpfprog.UnexplainedRootMapRootCtl]
	var sawKernel1 uint64
	if err = ctl.Lookup(rootCtlSawKernel1, &sawKernel1); err != nil {
		return fail(fmt.Errorf("read unexplained-root seed result: %w", err))
	}
	// In a child PID namespace the seed misses every process outside it,
	// and each of those would look like an unexplained root process.
	if sawKernel1 == 0 && unexplainedRootHostPIDNS {
		return fail(errors.New("CSM does not run in the host PID namespace, so it cannot see every process"))
	}
	if err = ctl.Update(rootCtlArmed, uint64(1), ebpf.UpdateAny); err != nil {
		return fail(fmt.Errorf("arm unexplained-root: %w", err))
	}
	if unexplainedRootOnLoad != nil {
		unexplainedRootOnLoad(coll)
	}

	// A frozen map refuses writes from every syscall file descriptor, so
	// root cannot add itself to either table through the bpf syscall.
	reason := ""
	tableErr, missErr, ctlErr := coll.Maps[bpfprog.UnexplainedRootMapRootOk].Freeze(), coll.Maps[bpfprog.UnexplainedRootMapRootMiss].Freeze(), ctl.Freeze()
	if err = cmp.Or(tableErr, missErr, ctlErr); err != nil {
		reason = "tracking table left writable: " + err.Error()
	}
	r, err := bpf.NewReader(coll.Maps[bpfprog.UnexplainedRootMapEvents], coll.Maps[bpfprog.UnexplainedRootMapQueueStats], decodeUnexplainedRootEvent)
	if err != nil {
		return fail(fmt.Errorf("unexplained-root reader: %w", err))
	}
	return kmitigation.NewHandle(coll, links, r), reason, nil
}

// seedUnexplainedRoot runs the task iterator once over every task.
func seedUnexplainedRoot(prog *ebpf.Program) error {
	it, err := link.AttachIter(link.IterOptions{Program: prog})
	if err != nil {
		return fmt.Errorf("attach unexplained-root seed: %w", err)
	}
	defer func() { _ = it.Close() }()
	rc, err := it.Open()
	if err != nil {
		return fmt.Errorf("open unexplained-root seed: %w", err)
	}
	defer func() { _ = rc.Close() }()
	if _, err = io.Copy(io.Discard, rc); err != nil {
		return fmt.Errorf("run unexplained-root seed: %w", err)
	}
	return nil
}
