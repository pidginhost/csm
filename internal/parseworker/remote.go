package parseworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/workerproc"
)

// OpParseRemote parses the body of a remote service's reply. The payload is a
// remotedata.Request and the body is the one descriptor; the reply carries
// the result as a sealed memfd, or a Refused reason and no descriptor.
const OpParseRemote = "parse_remote"

// ParseRemoteResult is the parse_remote reply.
type ParseRemoteResult struct {
	Refused string `json:"refused,omitempty"`
}

// RemoteTimeout bounds one parse_remote request.
const RemoteTimeout = 30 * time.Second

// RemoteConfig configures a RemoteReader. Launch gives each slot, in
// 0..len(remotedata.Kinds())-1, its launcher.
type RemoteConfig struct {
	Launch func(slot int) workerproc.Launcher
	Log    func(string, ...any)
	OnJob  func(outcome string, memory uint64)
}

// RemoteReader is the remotedata.Reader that parses in parse workers. Each
// kind of reply has a worker of its own: a source that takes over its worker
// must not get to answer for a source of another kind.
type RemoteReader struct {
	pool  *workerproc.Pool
	kinds []remotedata.Kind
}

// NewRemoteReader starts no worker; the first reply of each kind does.
func NewRemoteReader(cfg RemoteConfig) (*RemoteReader, error) {
	kinds := remotedata.Kinds()
	pool, err := workerproc.NewPool(workerproc.PoolConfig{Size: len(kinds), Config: func(slot int) workerproc.Config {
		return workerproc.Config{
			Name:        fmt.Sprintf("parse worker (%s)", kinds[slot]),
			Launch:      cfg.Launch(slot),
			Timeout:     RemoteTimeout,
			Limits:      Limits,
			Log:         cfg.Log,
			MaxJobs:     1000,
			IdleTimeout: time.Minute,
			OnJob:       cfg.OnJob,
			// A reply that kills the worker must not get the replies about
			// other addresses refused.
			BreakOnSpawnOnly: true,
		}
	}})
	if err != nil {
		return nil, err
	}
	return &RemoteReader{pool: pool, kinds: kinds}, nil
}

// Read has body parsed in the worker of req's kind. A body the worker refuses
// is an error that is not a worker failure.
func (r *RemoteReader) Read(ctx context.Context, req remotedata.Request, body io.Reader, accept func(reply []byte) error) error {
	slot := slices.Index(r.kinds, req.Kind)
	if slot < 0 {
		return fmt.Errorf("unknown kind of remote reply %q", req.Kind)
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	f, err := bodyFile(body)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var res ParseRemoteResult
	_, fds, err := r.pool.Call(ctx, slot, workerproc.Frame{Op: OpParseRemote, Payload: payload}, []*os.File{f},
		func(reply workerproc.Frame, fds []*os.File) (bool, error) {
			res = ParseRemoteResult{}
			dec := json.NewDecoder(bytes.NewReader(reply.Payload))
			dec.DisallowUnknownFields()
			if decErr := dec.Decode(&res); decErr != nil {
				return false, fmt.Errorf("parse_remote reply: %w", decErr)
			}
			if res.Refused != "" {
				if len(fds) != 0 {
					return false, errors.New("refused remote reply came with data")
				}
				return false, checkText(res.Refused, maxIncomplete)
			}
			data, readErr := readSealed(fds, remotedata.MaxReplyBytes)
			if readErr != nil {
				return false, readErr
			}
			return false, accept(data)
		})
	if err != nil {
		return err
	}
	for _, fd := range fds {
		_ = fd.Close()
	}
	if res.Refused != "" {
		return fmt.Errorf("remote reply refused: %s", res.Refused)
	}
	return nil
}

// readSealed reads the one descriptor of a reply, of at most max bytes.
func readSealed(fds []*os.File, max int64) ([]byte, error) {
	if len(fds) != 1 {
		return nil, fmt.Errorf("reply carries %d descriptors, want 1", len(fds))
	}
	// Seals first: the bytes must stay the ones checked here.
	if err := checkSealed(fds[0]); err != nil {
		return nil, err
	}
	st, err := fds[0].Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > max {
		return nil, fmt.Errorf("reply data of %d bytes is not acceptable", st.Size())
	}
	return io.ReadAll(io.NewSectionReader(fds[0], 0, st.Size()))
}

// Stop kills the workers and refuses later replies.
func (r *RemoteReader) Stop() error { return r.pool.Stop() }

// QueueStatuses publishes one requests row for the pool.
func (r *RemoteReader) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	return r.pool.QueueStatuses(now)
}
