package daemon

import (
	"cmp"
	"context"
	"path/filepath"

	"github.com/pidginhost/csm/internal/checkpolicy"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/obs"
)

func (d *Daemon) startMailLogReader(platformDefault string, handler ObservedLineHandler) {
	start := d.resumeMailLog(platformDefault, func(line maillog.Line) bool {
		return d.dispatchMailLogLine(line, handler)
	})
	d.MarkWatcher("maillog", false)
	queue := maillog.NewQueue()
	d.registerQueueSource("mail", queue)
	ctx, cancel := context.WithCancel(context.Background())
	d.wg.Add(2)
	obs.Go("maillog-stop", func() {
		defer d.wg.Done()
		select {
		case <-d.stopCh:
		case <-ctx.Done():
		}
		cancel()
	})
	obs.Go("maillog-supervisor", func() {
		defer d.wg.Done()
		defer cancel()
		defer d.MarkWatcher("maillog", false)
		defer start.close()
		d.waitLogsLive()
		maillog.Supervise(ctx, func() (maillog.Reader, error) {
			reader, err := maillog.New(d.currentCfg().MailLogs, platformDefault, queue)
			if err == nil {
				start.apply(reader)
			}
			return reader, err
		}, func(err error) {
			if err != nil {
				csmlog.Warn("mail log source unavailable; retrying", "err", err)
				d.handleMailLogSourceGone(err)
			} else {
				d.handleMailLogSourceRestored()
			}
		}, start.claimed(func(line maillog.Line) bool {
			return d.dispatchMailLogLine(line, handler)
		}))
	})
}

// resumeMailLog continues the mail log where the previous run left it, in the
// file or journal the reader is about to pick.
func (d *Daemon) resumeMailLog(platformDefault string, consume func(maillog.Line) bool) *readerStart {
	const name = "maillog"
	cfg := d.currentCfg().MailLogs
	journal, err := maillog.UsesJournal(cfg, platformDefault)
	switch {
	case err != nil:
		// The supervisor reports it, and reads the log from its end once it
		// can.
		return &readerStart{pos: d.logPositions.source(name)}
	case journal:
		return d.resumeJournal(name, cfg.Units, nil, d.mailSenderRules, consume)
	}
	path := cmp.Or(cfg.File, platformDefault)
	return d.resumeMailFile(name, path, filepath.Base(path), checkpolicy.ProducerMailLog, consume)
}
