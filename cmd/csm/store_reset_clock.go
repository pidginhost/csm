package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/admissionowner"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// storeResetClockResult is the saved clock before the reset, the system time
// it moves back to and the step between them. Done is false for a preview.
type storeResetClockResult struct {
	Saved, Now time.Time
	Back       time.Duration
	// Synchronized is whether the host's clock counts as synchronised.
	Synchronized bool
	Done         bool
}

// errClockNotBehind refuses a reset that would move the saved clock forward
// or nowhere: only a tick does that.
var errClockNotBehind = errors.New("the system clock is not behind the saved admission clock; there is nothing to reset")

// errClockUnsynchronized refuses a reset to a clock nothing vouches for: if it
// is the wrong one, every block would end once it is corrected.
var errClockUnsynchronized = errors.New("the system clock is not synchronised, so it may be the wrong one; synchronise it first, or add --force if this host has no time sync and the clock is right")

// runStoreResetClock moves the saved admission clock back to the system time,
// and with it every time the ledger and the firewall rows recorded. Without
// confirm it only reports the step. A clock that is not synchronised needs
// force: the operator says it is right. The daemon must be stopped: both files
// have one writer.
func runStoreResetClock(statePath string, confirm, force bool, read func() (admission.ClockReading, error), synchronized func() bool) (res storeResetClockResult, err error) {
	if statePath == "" {
		return res, errors.New("state path is empty")
	}
	if confirm {
		defer func() { recordClockReset(statePath, res, err) }()
	}
	if isDaemonLive() {
		return res, errRestoreDaemonLive
	}
	lock, err := acquireStoppedDaemonStateLock(statePath)
	if err != nil {
		return res, err
	}
	defer lock.Release()
	db, err := store.OpenForClockReset(statePath, confirm)
	if errors.Is(err, os.ErrNotExist) {
		return res, errors.New("this host has no saved admission clock")
	}
	if err != nil {
		return res, fmt.Errorf("opening state DB: %w", err)
	}
	defer func() { _ = db.Close() }()
	clock, err := store.ReadAdmissionClock(db)
	if err != nil {
		return res, err
	}
	if !clock.Initialized() {
		return res, errors.New("this host has no saved admission clock")
	}
	// An interrupted reset is finished before another is considered.
	ledgerMark := func() (time.Time, error) { return clock.Now(), nil }
	if err = store.FinishFirewallClockReset(statePath, ledgerMark); err != nil {
		return res, err
	}
	// Asked before the reading, so a correction between them is in it.
	vouched := synchronized()
	reading, err := read()
	if err != nil {
		return res, err
	}
	reading.Wall = reading.Wall.Round(0).UTC()
	res = storeResetClockResult{Saved: clock.Now(), Now: reading.Wall, Back: clock.Behind(reading), Synchronized: vouched}
	if res.Back == 0 {
		return res, errClockNotBehind
	}
	if !confirm {
		return res, nil
	}
	if !vouched && !force {
		return res, errClockUnsynchronized
	}
	var rows firewall.ClockResetStore
	if _, err = os.Lstat(filepath.Join(statePath, "firewall")); err == nil {
		// Only the daemon reports damage and keeps reports paused after it.
		if err = store.CheckFirewall(statePath); err != nil {
			return res, err
		}
		fw, _, openErr := store.OpenFirewall(statePath, ledgerMark)
		if openErr != nil {
			return res, openErr
		}
		defer func() { err = errors.Join(err, fw.Close()) }()
		rows = fw
	} else if !errors.Is(err, os.ErrNotExist) {
		return res, err
	}
	if err = firewall.PrepareClockReset(statePath, rows, res.Back, res.Saved); err != nil {
		return res, err
	}
	if err = store.SetAdmissionClockBack(db, reading); err != nil {
		// A failed sync does not prove which clock will survive a restart.
		// Leave the marker for the next opener to compare with the ledger.
		return res, err
	}
	res.Done = true
	if err = firewall.FinishClockReset(statePath, rows, res.Now); err != nil {
		return res, fmt.Errorf("the saved clock was set back, but the firewall rows still have to move; the daemon retries at its next start: %w", err)
	}
	return res, nil
}

func recordClockReset(statePath string, res storeResetClockResult, err error) {
	rec := actionlog.Record{Op: "operate.reset_clock", Action: "reset_clock", ActorDetail: "csm store reset-clock", Target: statePath, Result: actionlog.Applied}
	if !res.Saved.IsZero() {
		format := "saved clock %s, system clock %s"
		if res.Done {
			format = "saved clock moved from %s back to %s"
		}
		rec.Reason = fmt.Sprintf(format, res.Saved.Format(time.RFC3339), res.Now.Format(time.RFC3339))
		if !res.Synchronized {
			rec.Reason += "; the system clock was not synchronised"
		}
	}
	if err != nil {
		rec.Result, rec.Error = actionlog.Failed, err.Error()
		if errors.Is(err, errClockNotBehind) || errors.Is(err, errClockUnsynchronized) || errors.Is(err, errRestoreDaemonLive) {
			rec.Result = actionlog.Refused
		}
	}
	actionlog.Write(rec)
}

func runStoreResetClockCLI() {
	words, flags, err := strictArgs(os.Args[3:], "--confirm", "--force", "--help", "-h")
	if err != nil || len(words) != 0 {
		if err != nil {
			fmt.Fprintf(os.Stderr, "csm store reset-clock: %v\n", err)
		}
		printStoreResetClockUsage()
		os.Exit(2)
	}
	if flags["--help"] || flags["-h"] {
		printStoreResetClockUsage()
		return
	}
	cfg := loadConfigLiteWith(secretFreeLoadOptions)
	res, err := runStoreResetClock(cfg.StatePath, flags["--confirm"], flags["--force"], admissionowner.ReadClock, admissionowner.ClockSynchronized)
	if !res.Saved.IsZero() {
		fmt.Printf("saved clock:  %s\n", res.Saved.Format(time.RFC3339))
		fmt.Printf("system clock: %s", res.Now.Format(time.RFC3339))
		if res.Back > 0 {
			fmt.Printf(" (%s behind)", res.Back.Round(time.Second))
		}
		fmt.Println()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "csm store reset-clock: %v\n", err)
		os.Exit(1)
	}
	if res.Done {
		fmt.Println("reset-clock done: start the daemon to resume: systemctl start csm")
		return
	}
	if !res.Synchronized {
		fmt.Println("The system clock is NOT synchronised. Correct it first; --confirm refuses it without --force.")
	}
	fmt.Println("If the system clock is right, rerun with --confirm to set the saved clock back to it.")
}

func printStoreResetClockUsage() {
	fmt.Fprintln(os.Stderr, `csm store reset-clock - set the saved admission clock back to the system time

Usage:
  csm store reset-clock [--confirm [--force]] [--config <path>] [--config-dir <path>]

Flags:
  --confirm   Set the clock back. Without it the command prints both
              clocks without starting a new reset. It finishes any
              interrupted reset first.
  --force     Accept a system clock that is not synchronised, on a host
              without time sync. If that clock is wrong, every temporary
              block ends once it is corrected.

Automatic blocks wait while the system clock is behind the time CSM last
saved. That happens after the clock ran ahead and was corrected. Check that
the system clock is right first. Blocks keep the time they had left, and the
hourly block budget is not refilled.

Requires the daemon to be stopped (systemctl stop csm).`)
}
