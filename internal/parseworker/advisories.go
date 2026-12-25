package parseworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/workerproc"
)

// OpReadAdvisories parses a downloaded advisory feed whose signature the
// daemon has checked. The request carries the feed as its one descriptor; the
// reply carries the installed form as a sealed memfd, or a Refused reason and
// no descriptor.
const OpReadAdvisories = "read_advisories"

// ReadAdvisoriesResult is the read_advisories reply.
type ReadAdvisoriesResult struct {
	Refused string `json:"refused,omitempty"`
}

// AdvisoryReader parses advisory feeds in one parse worker, which lives until
// Stop.
type AdvisoryReader struct {
	proc *workerproc.Supervisor
}

// NewAdvisoryReader starts no worker; the first Read does.
func NewAdvisoryReader(cfg ListerConfig) (*AdvisoryReader, error) {
	proc, err := workerproc.New(workerproc.Config{
		Name:      "parse worker (advisories)",
		Launch:    cfg.Launch,
		Timeout:   time.Minute,
		Limits:    Limits,
		Log:       cfg.Log,
		OnFailure: cfg.OnFailure,
		OnJob:     cfg.OnJob,
	})
	if err != nil {
		return nil, err
	}
	return &AdvisoryReader{proc: proc}, nil
}

// Read returns the installed form of the feed in f, checked record by record.
// A feed the worker refuses is an error that is not a worker failure.
func (r *AdvisoryReader) Read(ctx context.Context, f *os.File) ([]byte, advisory.Header, error) {
	var res ReadAdvisoriesResult
	var data []byte
	var head advisory.Header
	_, fds, err := r.proc.Call(ctx, workerproc.Frame{Op: OpReadAdvisories}, []*os.File{f},
		func(reply workerproc.Frame, fds []*os.File) (bool, error) {
			res = ReadAdvisoriesResult{}
			dec := json.NewDecoder(bytes.NewReader(reply.Payload))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&res); err != nil {
				return false, fmt.Errorf("read_advisories reply: %w", err)
			}
			if res.Refused != "" {
				if len(fds) != 0 {
					return false, errors.New("refused feed came with data")
				}
				return false, checkText(res.Refused, maxIncomplete)
			}
			var err error
			data, head, err = readInstalled(fds)
			return false, err
		})
	if err != nil {
		return nil, advisory.Header{}, err
	}
	for _, fd := range fds {
		_ = fd.Close()
	}
	if res.Refused != "" {
		return nil, advisory.Header{}, fmt.Errorf("advisory feed refused: %s", res.Refused)
	}
	return data, head, nil
}

func readInstalled(fds []*os.File) ([]byte, advisory.Header, error) {
	if len(fds) != 1 {
		return nil, advisory.Header{}, fmt.Errorf("feed carries %d descriptors, want 1", len(fds))
	}
	// Seals first: the bytes must stay the ones checked here.
	if err := checkSealed(fds[0]); err != nil {
		return nil, advisory.Header{}, err
	}
	st, err := fds[0].Stat()
	if err != nil {
		return nil, advisory.Header{}, err
	}
	if !st.Mode().IsRegular() || st.Size() > advisory.MaxInstalledBytes {
		return nil, advisory.Header{}, fmt.Errorf("feed of %d bytes is not acceptable", st.Size())
	}
	data, err := io.ReadAll(io.NewSectionReader(fds[0], 0, st.Size()))
	if err != nil {
		return nil, advisory.Header{}, err
	}
	head, err := advisory.ReadInstalled(bytes.NewReader(data), func(advisory.Record) {})
	return data, head, err
}

// Stop kills the worker and refuses later reads.
func (r *AdvisoryReader) Stop() error { return r.proc.Stop() }
