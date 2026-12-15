package crawlreplay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// ReadBudget caps one follower tick: bytes and time per file turn and per
// tick. Its JSON form is readBudgetJSON.
type ReadBudget struct {
	PerFileBytes, PerTickBytes int64
	PerFile, PerTick           time.Duration
}

// readBudgetJSON is ReadBudget with its durations in integer nanoseconds,
// which the strict decoder reads without a duration format.
type readBudgetJSON struct {
	PerFileBytes int64 `json:"per_file_bytes"`
	PerTickBytes int64 `json:"per_tick_bytes"`
	PerFile      int64 `json:"per_file"`
	PerTick      int64 `json:"per_tick"`
}

// MarshalJSON writes the budget's closed form.
func (b ReadBudget) MarshalJSON() ([]byte, error) {
	return json.Marshal(readBudgetJSON{b.PerFileBytes, b.PerTickBytes, int64(b.PerFile), int64(b.PerTick)})
}

// UnmarshalJSON reads the budget's closed form strictly.
func (b *ReadBudget) UnmarshalJSON(raw []byte) error {
	var v readBudgetJSON
	if err := DecodeStrictJSON(raw, &v); err != nil {
		return err
	}
	*b = ReadBudget{v.PerFileBytes, v.PerTickBytes, time.Duration(v.PerFile), time.Duration(v.PerTick)}
	return nil
}

func (b ReadBudget) validate() error {
	if b.PerFileBytes < 1 || b.PerTickBytes < 1 || b.PerFile < 1 || b.PerTick < 1 {
		return ErrParams
	}
	return nil
}

// BudgetFile is one inventory site's log: its owning account, its site and
// where to read it.
type BudgetFile struct{ Account, Site, Path string }

// BudgetTick is one tick's accounting by site: bytes read and time spent by
// every site served, sites whose file was replaced or shrank and so started
// again from zero, and the tick's total bytes and elapsed time. It holds no
// paths. Its JSON form is budgetTickJSON.
type BudgetTick struct {
	Read    map[string]int64
	Total   int64
	Rotated []string
	Elapsed time.Duration
	Spent   map[string]time.Duration
}

// budgetTickJSON is BudgetTick with its durations in integer nanoseconds.
type budgetTickJSON struct {
	Read    map[string]int64 `json:"read"`
	Total   int64            `json:"total"`
	Rotated []string         `json:"rotated,omitempty"`
	Elapsed int64            `json:"elapsed"`
	Spent   map[string]int64 `json:"spent"`
}

// MarshalJSON writes the tick's closed form.
func (t BudgetTick) MarshalJSON() ([]byte, error) {
	v := budgetTickJSON{Read: t.Read, Total: t.Total, Rotated: t.Rotated, Elapsed: int64(t.Elapsed), Spent: map[string]int64{}}
	for site, d := range t.Spent {
		v.Spent[site] = int64(d)
	}
	return json.Marshal(v)
}

// UnmarshalJSON reads the tick's closed form strictly.
func (t *BudgetTick) UnmarshalJSON(raw []byte) error {
	var v budgetTickJSON
	if err := DecodeStrictJSON(raw, &v); err != nil {
		return err
	}
	*t = BudgetTick{Read: v.Read, Total: v.Total, Rotated: v.Rotated, Elapsed: time.Duration(v.Elapsed), Spent: map[string]time.Duration{}}
	for site, d := range v.Spent {
		t.Spent[site] = time.Duration(d)
	}
	return nil
}

// BudgetSource reads a log. A zero-length p only reports the file. Every
// call returns the file's current identity and size, at the end of the
// file too, and returns context.DeadlineExceeded when the deadline stops
// it.
type BudgetSource interface {
	ReadAt(path string, offset int64, p []byte, deadline time.Time) (identity string, size int64, n int, err error)
}

// budgetScratch is the fixed buffer every read goes through.
const budgetScratch = 32 << 10

// BudgetRunner models a follower's fair, budgeted reads. Each tick serves
// one site per account per round, accounts and each account's sites in
// input order, and gives each file at most one turn. The account cursor and
// every account's site cursor carry over to the next tick, and move on
// after a stall or the end of a file as after any turn. Each file keeps its
// identity, offset and size between ticks.
type BudgetRunner struct {
	b       ReadBudget
	now     func() time.Time
	src     BudgetSource
	scratch []byte
	files   map[string]*budgetFile // by site
	account string                 // the account the next tick serves first
	cursor  map[string]string      // per account, the site it serves next
}

type budgetFile struct {
	identity     string
	offset, size int64
}

// NewBudgetRunner starts a runner with four positive caps.
func NewBudgetRunner(b ReadBudget, now func() time.Time, src BudgetSource) (*BudgetRunner, error) {
	if err := b.validate(); err != nil || now == nil || src == nil {
		return nil, ErrParams
	}
	return &BudgetRunner{b: b, now: now, src: src, scratch: make([]byte, budgetScratch),
		files: map[string]*budgetFile{}, cursor: map[string]string{}}, nil
}

// errOverrun reports a source call that returned after its deadline.
var errOverrun = fmt.Errorf("%w: a read overran its deadline", ErrMeasurement)

type budgetAccount struct {
	name       string
	files      []BudgetFile
	next, left int
}

// groupFiles orders accounts and their sites as the inventory lists them.
// Every field is required. Sites and paths must be unique.
func groupFiles(files []BudgetFile) ([]budgetAccount, error) {
	var accounts []budgetAccount
	index := map[string]int{}
	sites, paths := map[string]bool{}, map[string]bool{}
	for _, f := range files {
		if f.Account == "" || f.Site == "" || f.Path == "" || sites[f.Site] || paths[f.Path] {
			return nil, ErrParams
		}
		sites[f.Site], paths[f.Path] = true, true
		i, ok := index[f.Account]
		if !ok {
			i = len(accounts)
			index[f.Account] = i
			accounts = append(accounts, budgetAccount{name: f.Account})
		}
		accounts[i].files = append(accounts[i].files, f)
	}
	return accounts, nil
}

// position finds name in a list, or the start when it is gone.
func position[T any](list []T, name func(T) string, want string) int {
	for i, v := range list {
		if name(v) == want {
			return i
		}
	}
	return 0
}

// Tick runs one budgeted tick over one inventory file per site. It stops as
// soon as the tick's bytes or time reach their cap, or every file has had
// its turn. A source error other than a stall or the end of a file is
// returned. A call that returns after its deadline is recorded as it
// happened and fails the tick with ErrMeasurement.
func (r *BudgetRunner) Tick(files []BudgetFile) (BudgetTick, error) {
	start := r.now()
	accounts, err := groupFiles(files)
	if err != nil {
		return BudgetTick{}, err
	}
	end := start.Add(r.b.PerTick)
	tk := BudgetTick{Read: map[string]int64{}, Spent: map[string]time.Duration{}}
	// Only accounts with turns left enter the next round. Resolve each
	// cursor once so even a skewed inventory takes linear work per tick.
	first := position(accounts, func(x budgetAccount) string { return x.name }, r.account)
	round := make([]int, len(accounts))
	for i := range accounts {
		a := &accounts[i]
		a.next = position(a.files, func(f BudgetFile) string { return f.Site }, r.cursor[a.name])
		a.left = len(a.files)
		round[i] = (first + i) % len(accounts)
	}
ticks:
	for len(round) > 0 && r.now().Before(end) {
		next := round[:0]
		for _, i := range round {
			acct := &accounts[i]
			f := acct.files[acct.next]
			begin := r.now()
			if !begin.Before(end) {
				break ticks
			}
			acct.next = (acct.next + 1) % len(acct.files)
			r.cursor[acct.name] = acct.files[acct.next].Site
			r.account = accounts[(i+1)%len(accounts)].name
			if err := r.turn(f, &tk, begin, end); err != nil {
				tk.Elapsed = r.now().Sub(start)
				return tk, err
			}
			if tk.Total == r.b.PerTickBytes {
				break ticks
			}
			acct.left--
			if acct.left > 0 {
				next = append(next, i)
			}
		}
		round = next
	}
	tk.Elapsed = r.now().Sub(start)
	if tk.Elapsed > r.b.PerTick {
		return tk, errOverrun
	}
	return tk, nil
}

// budgetCall is one source call as the runner saw it: late when it
// returned after its deadline.
type budgetCall struct {
	identity string
	size     int64
	n        int
	err      error
	late     bool
}

// turn serves one file: a stat, then reads from its saved offset, each
// bounded by the bytes left to the file and the tick and by the scratch
// buffer, until a cap, the size the stat reported, a stall or the end of
// the file. Its deadline is the earlier of the file's and the tick's.
func (r *BudgetRunner) turn(f BudgetFile, tk *BudgetTick, begin, tickEnd time.Time) error {
	deadline := begin.Add(r.b.PerFile)
	if tickEnd.Before(deadline) {
		deadline = tickEnd
	}
	tk.Read[f.Site], tk.Spent[f.Site] = 0, 0
	call := func(offset int64, p []byte) budgetCall {
		var c budgetCall
		c.identity, c.size, c.n, c.err = r.src.ReadAt(f.Path, offset, p, deadline)
		now := r.now()
		tk.Spent[f.Site] = now.Sub(begin)
		c.late = now.After(deadline)
		return c
	}
	stat := call(0, r.scratch[:0])
	switch {
	case stat.late:
		return errOverrun
	case errors.Is(stat.err, context.DeadlineExceeded):
		return nil
	case stat.err != nil && !errors.Is(stat.err, io.EOF):
		return stat.err
	case stat.size < 0:
		return ErrMeasurement
	}
	st := r.files[f.Site]
	if st == nil {
		st = &budgetFile{identity: stat.identity}
		r.files[f.Site] = st
	} else if st.identity != stat.identity || stat.size < st.size {
		tk.Rotated = append(tk.Rotated, f.Site)
		*st = budgetFile{identity: stat.identity}
	}
	st.size = stat.size
	limit := stat.size
	var moved int64
	for moved < r.b.PerFileBytes && tk.Total < r.b.PerTickBytes && st.offset < limit && r.now().Before(deadline) {
		want := min(r.b.PerFileBytes-moved, r.b.PerTickBytes-tk.Total, int64(len(r.scratch)), limit-st.offset)
		c := call(st.offset, r.scratch[:want])
		if c.n < 0 || int64(c.n) > want {
			return ErrMeasurement
		}
		moved += int64(c.n)
		tk.Total += int64(c.n)
		tk.Read[f.Site] += int64(c.n)
		st.offset += int64(c.n)
		switch {
		case c.late:
			return errOverrun
		case c.err != nil && !errors.Is(c.err, context.DeadlineExceeded) && !errors.Is(c.err, io.EOF):
			return c.err
		case c.size < 0:
			return ErrMeasurement
		case c.identity != st.identity || c.size < st.size:
			// Replaced or shrunk during the read: the bytes moved count,
			// but the file starts again from zero.
			tk.Rotated = append(tk.Rotated, f.Site)
			*st = budgetFile{identity: c.identity, size: c.size}
			return nil
		}
		st.size = c.size
		if c.n == 0 || errors.Is(c.err, io.EOF) || errors.Is(c.err, context.DeadlineExceeded) {
			return nil
		}
	}
	return nil
}
