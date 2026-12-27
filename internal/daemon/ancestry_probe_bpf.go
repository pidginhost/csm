//go:build linux && bpf

package daemon

import (
	"math"
	"sync/atomic"

	"github.com/pidginhost/csm/internal/processctx"
)

var ancestryCache atomic.Pointer[processctx.Cache]

func init() { cachedAncestryEvidence = cacheAncestryEvidence }

// wireAncestryCache publishes the optional cache while file monitors may
// already be reading provenance. The probe itself stays fixed after init.
func wireAncestryCache(cache *processctx.Cache) { ancestryCache.Store(cache) }

func cacheAncestryEvidence(pid uint32, panelRoots []string) ancestryEvidence {
	var ev ancestryEvidence
	cache := ancestryCache.Load()
	if cache == nil || pid == 0 || pid > math.MaxInt32 {
		return ev
	}
	for cur := cache.Materialize(int(pid)); cur != nil && cur.PID > 1; cur = cur.Parent {
		if !cur.UIDKnown || !cur.Root {
			ev.cacheRejected = true
			break
		}
		root, panel := checkCachedProcess(cur, panelRoots)
		if !root {
			cache.RevokeRoot(cur)
			ev.cacheRejected = true
			break
		}
		if isPackageManagerComm(cur.Comm) {
			ev.packageManager = true
		}
		if panel {
			ev.panelTool = true
			panelRoots = nil
		}
		// PPIDs are just numbers. An entry newer than the child cannot
		// establish who started it, even if both have since exited.
		if cur.Parent != nil && cur.StartedAt != nil && cur.Parent.StartedAt != nil && cur.Parent.StartedAt.After(*cur.StartedAt) {
			ev.cacheRejected = true
			break
		}
	}
	return ev
}

// A live process may have dropped root or its PID may have changed hands.
// Only an exited process can rely on the cached credentials alone.
func checkCachedProcess(cur *processctx.ProcessContext, panelRoots []string) (root, panel bool) {
	if !cur.ExeResolved || !exeInPanelRoot(cur.Exe, panelRoots) {
		panelRoots = nil
	}
	// #nosec G115 -- Linux task IDs fit in a signed pid_t.
	p, err := readProcStatus(int32(cur.PID), panelRoots)
	if err != nil {
		gone := procGone(err)
		return gone, gone && trustedPanelExe(cur.Exe, panelRoots)
	}
	if !p.root || int(p.ppid) != cur.PPID || p.comm != cur.Comm {
		return false, false
	}
	// Exec preserves the start time and can preserve the name too.
	if len(panelRoots) != 0 && p.exe != cur.Exe {
		return false, false
	}
	if cur.StartedAt != nil {
		if started, ok := processCtxReadStartedAt(cur.PID); !ok || !started.Equal(*cur.StartedAt) {
			return false, false
		}
	}
	return true, p.panelTool
}
