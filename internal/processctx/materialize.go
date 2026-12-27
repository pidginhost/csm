package processctx

import "time"

// Materialize walks the PPID chain starting at pid up to MaxParentDepth and
// returns a ProcessContext tree. Returns nil if pid is not in the cache.
// Cycle-safe: tracks visited PIDs.
func (c *Cache) Materialize(pid int) *ProcessContext {
	root, ok := c.Get(pid)
	if !ok {
		return nil
	}
	return c.materializeFromRoot(root)
}

// MaterializeVerified returns a materialized context only when the cached root
// entry still matches the event snapshot. The bool return reports whether the
// root entry still needs an off-path /proc read.
func (c *Cache) MaterializeVerified(pid, uid int, uidKnown bool, comm string) (*ProcessContext, bool) {
	root, ok := c.Get(pid)
	if !ok {
		return nil, false
	}
	if !matchesSnapshot(root, uid, uidKnown, comm) {
		return nil, false
	}
	return c.materializeFromRoot(root), !root.ProcRead
}

// MaterializeVerifiedSnapshot returns a materialized context only when the
// cached root entry still matches the full detector snapshot, including the
// process start time when one was captured.
func (c *Cache) MaterializeVerifiedSnapshot(req EnrichRequest) (*ProcessContext, bool) {
	root, ok := c.Get(req.PID)
	if !ok {
		return nil, false
	}
	if !matchesSnapshot(root, req.UID, req.UIDKnown, req.Comm) {
		return nil, false
	}
	if !processStartMatches(req.StartedAt, root.StartedAt) {
		return nil, false
	}
	return c.materializeFromRoot(root), !root.ProcRead
}

func (c *Cache) materializeFromRoot(root processEntry) *ProcessContext {
	visited := map[int]bool{root.PID: true}
	head := toContext(root)
	cur := head
	parentPID := root.PPID
	for depth := 1; depth < MaxParentDepth; depth++ {
		if parentPID <= 0 || visited[parentPID] {
			break
		}
		entry, ok := c.Get(parentPID)
		if !ok {
			break
		}
		visited[entry.PID] = true
		cur.Parent = toContext(entry)
		cur = cur.Parent
		parentPID = entry.PPID
	}
	return head
}

func matchesSnapshot(e processEntry, uid int, uidKnown bool, comm string) bool {
	if uidKnown {
		if !e.UIDKnown || e.UID != uid {
			return false
		}
	}
	if comm != "" && e.Comm != comm {
		return false
	}
	return true
}

func toContext(e processEntry) *ProcessContext {
	var startedAt *time.Time
	if !e.StartedAt.IsZero() {
		t := e.StartedAt
		startedAt = &t
	}
	return &ProcessContext{
		PID:         e.PID,
		PPID:        e.PPID,
		UID:         e.UID,
		UIDKnown:    e.UIDKnown,
		Root:        e.Root,
		version:     e.version,
		User:        e.User,
		Account:     e.Account,
		Comm:        e.Comm,
		Exe:         e.Exe,
		ExeResolved: e.ProcRead && e.Exe != "",
		Cmdline:     append([]string(nil), e.Cmdline...),
		StartedAt:   startedAt,
	}
}
