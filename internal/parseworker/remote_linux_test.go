package parseworker

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/workerproc"
)

func remoteReader(t *testing.T, env ...string) *RemoteReader {
	t.Helper()
	r, err := NewRemoteReader(RemoteConfig{Launch: func(int) workerproc.Launcher {
		return workerproc.ExecLauncher(os.Args[0], []string{"-test.run=^TestRemoteWorkerHelper$"},
			append(os.Environ(), append([]string{"CSM_TEST_REMOTE_WORKER=1"}, env...)...))
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Stop() })
	return r
}

// TestRemoteWorkerHelper is not a real test: it is the worker process.
func TestRemoteWorkerHelper(t *testing.T) {
	if os.Getenv("CSM_TEST_REMOTE_WORKER") != "1" {
		return
	}
	conn, err := workerproc.ChildConn()
	if err != nil {
		os.Exit(2)
	}
	if mode := os.Getenv("CSM_TEST_REMOTE_LIE"); mode != "" {
		err = workerproc.Serve(context.Background(), conn, Limits, lyingRemoteHandler(mode))
	} else {
		err = Serve(context.Background(), conn)
	}
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func lyingRemoteHandler(mode string) workerproc.Handler {
	return func(_ context.Context, req workerproc.Frame, _ []*os.File) (workerproc.Frame, []*os.File) {
		if req.Op == workerproc.OpHello {
			return workerproc.HelloReply(ProtocolVersion), nil
		}
		ok := workerproc.Frame{Payload: json.RawMessage(`{}`)}
		data := []byte("192.0.2.0/24\n")
		switch mode {
		case "tab":
			return remoteResult("a\tb"), nil
		case "long refusal":
			return remoteResult(strings.Repeat("x", 257)), nil
		case "long error":
			return workerproc.Frame{Error: strings.Repeat("x", 1024)}, nil
		case "null":
			return workerproc.Frame{Payload: json.RawMessage("null")}, []*os.File{memfdWith(data)}
		case "unsealed":
			return ok, []*os.File{memfdWithSeals(data, 0)}
		case "no descriptor":
			return ok, nil
		case "refused with data":
			return workerproc.Frame{Payload: json.RawMessage(`{"refused":"x"}`)}, []*os.File{memfdWith(data)}
		case "refused with newline":
			return workerproc.Frame{Payload: json.RawMessage(`{"refused":"x\ny"}`)}, nil
		case "unknown field":
			return workerproc.Frame{Payload: json.RawMessage(`{"more":1}`)}, []*os.File{memfdWith(data)}
		case "too large":
			f := memfdWithSeals(nil, 0)
			_ = f.Truncate(remotedata.MaxReplyBytes + 1)
			_, _ = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, listingSeals)
			return ok, []*os.File{f}
		case "crash":
			os.Exit(3)
		}
		return ok, []*os.File{memfdWith([]byte("192.0.2.0/24 and more\n"))}
	}
}

func accepting(got *[]byte) func([]byte) error {
	return func(reply []byte) error { *got = bytes.Clone(reply); return nil }
}

func TestRemoteBodyIsParsedInWorker(t *testing.T) {
	r := remoteReader(t)
	var got []byte
	feed := remotedata.Request{Kind: remotedata.KindThreatFeed}
	if err := r.Read(context.Background(), feed, strings.NewReader("192.0.2.7 # seen\n198.51.100.0/24\n"), accepting(&got)); err != nil {
		t.Fatal(err)
	}
	if string(got) != "192.0.2.7\n198.51.100.0/24\n" {
		t.Errorf("reply = %q", got)
	}

	// The request's address reaches the worker.
	history := `[{"ip":"192.0.2.1","action":"reject"},{"ip":"192.0.2.1","action":"reject"}]`
	for ip, want := range map[string]string{"192.0.2.1": `{"score":50}`, "192.0.2.2": `{"score":0}`} {
		if err := r.Read(context.Background(), remotedata.Request{Kind: remotedata.KindRspamd, IP: ip}, strings.NewReader(history), accepting(&got)); err != nil || string(got) != want {
			t.Errorf("rspamd %s = %s, %v, want %s", ip, got, err, want)
		}
	}
}

// Signed content goes through the same worker process, each kind in its own.
func TestSignedContentIsParsedInWorker(t *testing.T) {
	r := remoteReader(t)
	remotedata.SetReader(r)
	t.Cleanup(func() { remotedata.SetReader(nil) })
	ctx := t.Context()

	// Keep the hexadecimal suffixes in lexical order, as published.
	const first, entries = 0x1000, 20_000
	var body strings.Builder
	body.WriteString(`{"version":7,"entries":[`)
	for i := range entries {
		if i > 0 {
			body.WriteByte(',')
		}
		fmt.Fprintf(&body, `{"ip":"2001:db8::%x","score":80,"classes":["bruteforce","spam"],"last_seen":"2026-01-02T03:04:05Z"}`, first+i)
	}
	body.WriteString(`]}`)
	list, err := remotedata.ReadScoredList(ctx, strings.NewReader(body.String()))
	if err != nil || list.Version != 7 || len(list.Entries) != entries || list.Entries[entries-1].IP != fmt.Sprintf("2001:db8::%x", first+entries-1) {
		t.Errorf("list version %d with %d entries, %v", list.Version, len(list.Entries), err)
	}
	if rules, rulesErr := remotedata.Rules(ctx, strings.NewReader("version: 2\nrules: [{name: a, patterns: [\"<?php\"]}]\n")); rulesErr != nil || rules.Version != 2 || len(rules.Rules) != 1 || rules.Rules[0].Patterns[0] != "<?php" {
		t.Errorf("rules = %+v, %v", rules, rulesErr)
	}
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	w, _ := zw.Create("rules.yar")
	_, _ = w.Write([]byte("rule keep { condition: true }\nrule drop { condition: true }\n"))
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	if text, count, err := remotedata.ForgeRules(ctx, "rules.yar", []string{"drop"}, &archive); err != nil || count != 1 || string(text) != "rule keep { condition: true }\n\n" {
		t.Errorf("forge = %q, %d, %v", text, count, err)
	}
	if tag, err := remotedata.ReleaseTag(ctx, strings.NewReader(`{"tag_name":"v1"}`)); err != nil || tag != "v1" {
		t.Errorf("tag = %q, %v", tag, err)
	}
	// The callers tell a bad download from a worker that cannot run.
	if _, err := remotedata.Rules(ctx, strings.NewReader("rules: 7\n")); !errors.Is(err, remotedata.ErrRefused) || errors.Is(err, workerproc.ErrWorkerFailed) {
		t.Errorf("malformed rules: %v", err)
	}
	if n := slices.IndexFunc(r.pool.Stats(), func(s workerproc.Stats) bool { return s.Spawns > 1 }); n >= 0 {
		t.Errorf("slot %d started its worker again", n)
	}
}

// Sources are of different trust, so one source's worker never reads the
// next source's reply.
func TestRemoteSourcesDoNotShareAWorker(t *testing.T) {
	r := remoteReader(t)
	for _, kind := range []remotedata.Kind{remotedata.KindThreatFeed, remotedata.KindCloudflare, remotedata.KindThreatFeed} {
		if err := r.Read(context.Background(), remotedata.Request{Kind: kind}, strings.NewReader("192.0.2.0/24\n"), func([]byte) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	pids := map[int]bool{}
	for _, s := range r.pool.Stats() {
		if s.Spawns > 1 {
			t.Errorf("a source started %d workers", s.Spawns)
		}
		if s.Spawns == 1 {
			pids[s.LastPID] = true
		}
	}
	if len(pids) != 2 {
		t.Errorf("two sources used %d workers", len(pids))
	}
}

func TestRemoteRefusedBodyIsNotAWorkerFailure(t *testing.T) {
	r := remoteReader(t)
	req := remotedata.Request{Kind: remotedata.KindRDAP}
	accepted := func([]byte) error { t.Error("a refused body was accepted"); return nil }
	if err := r.Read(context.Background(), req, strings.NewReader("<html>"), accepted); err == nil || errors.Is(err, workerproc.ErrWorkerFailed) {
		t.Errorf("err = %v", err)
	}
	if err := r.Read(context.Background(), req, strings.NewReader(`{"name":"NET"}`), func([]byte) error { return nil }); err != nil {
		t.Errorf("the next reply: %v", err)
	}
}

// A body that cannot be read whole never reaches a worker.
func TestRemoteBrokenBodyStartsNoWorker(t *testing.T) {
	r := remoteReader(t)
	broken := errors.New("connection reset")
	body := io.MultiReader(strings.NewReader("192.0.2.0/24\n"), errReader{broken})
	if err := r.Read(context.Background(), remotedata.Request{Kind: remotedata.KindCloudflare}, body, func([]byte) error { return nil }); !errors.Is(err, broken) {
		t.Errorf("err = %v", err)
	}
	if slices.ContainsFunc(r.pool.Stats(), func(s workerproc.Stats) bool { return s.Spawns > 0 }) {
		t.Error("a worker was started")
	}
	if err := r.Read(context.Background(), remotedata.Request{Kind: "other"}, strings.NewReader(""), func([]byte) error { return nil }); err == nil {
		t.Error("an unknown kind was read")
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func TestRemoteLyingWorkerIsRejected(t *testing.T) {
	remotedata.SetReader(nil)
	t.Cleanup(func() { remotedata.SetReader(nil) })
	for _, mode := range []string{"tab", "long refusal", "null", "unsealed", "no descriptor", "refused with data", "refused with newline", "unknown field", "too large", "crash", "bad record"} {
		r := remoteReader(t, "CSM_TEST_REMOTE_LIE="+mode)
		remotedata.SetReader(r)
		if nets, err := remotedata.CloudflareRanges(context.Background(), strings.NewReader("")); !errors.Is(err, workerproc.ErrWorkerFailed) || nets != nil {
			t.Errorf("%s: %v, err = %v", mode, nets, err)
		}
	}
}

func TestRemoteProtocolErrorDoesNotForwardWorkerText(t *testing.T) {
	r := remoteReader(t, "CSM_TEST_REMOTE_LIE=long error")
	err := r.Read(t.Context(), remotedata.Request{Kind: remotedata.KindAbuseIPDB}, strings.NewReader("{}"), nil)
	if !errors.Is(err, workerproc.ErrWorkerFailed) || workerproc.FailureReason(err) != workerproc.ReasonProtocol || len(err.Error()) > 256 {
		t.Error("unbounded or misclassified worker error")
	}
}

func TestRemoteQueuePublication(t *testing.T) {
	r := remoteReader(t)
	if q, ok := r.QueueStatuses(time.Now())["requests"]; !ok || q.InFlight != 0 || q.Capacity != len(remotedata.Kinds()) {
		t.Errorf("requests row = %+v, present %v", q, ok)
	}
}

func FuzzRemoteReply(f *testing.F) {
	f.Add([]byte(`{}`), []byte("192.0.2.0/24\n"))
	f.Add([]byte(`{"refused":"not a list"}`), []byte{})
	f.Add([]byte(`{"refused":"a\u001b[2Jb"}`), []byte{})
	f.Add([]byte(`{"path":"/etc"}`), []byte("x"))
	f.Add([]byte(`null`), []byte{})
	f.Fuzz(func(t *testing.T, payload, data []byte) {
		if !json.Valid(payload) {
			return // No frame can carry it.
		}
		r, err := NewRemoteReader(RemoteConfig{Launch: func(int) workerproc.Launcher {
			return func(context.Context) (workerproc.Process, error) {
				w := &fuzzWorker{done: make(chan struct{})}
				w.conn, w.peer = connPair(t)
				go func() {
					defer close(w.done)
					_ = workerproc.Serve(context.Background(), w.peer, Limits, func(context.Context, workerproc.Frame, []*os.File) (workerproc.Frame, []*os.File) {
						var fds []*os.File
						if !bytes.Contains(payload, []byte("refused")) {
							fds = append(fds, memfdWith(data))
						}
						return workerproc.Frame{Payload: payload}, fds
					})
				}()
				return w, nil
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Stop() }()
		var got []byte
		accepted := false
		err = r.Read(context.Background(), remotedata.Request{Kind: remotedata.KindCloudflare}, strings.NewReader(""), func(reply []byte) error {
			got, accepted = bytes.Clone(reply), true
			return nil
		})
		if accepted != (err == nil) || accepted && !bytes.Equal(got, data) {
			t.Fatalf("payload %q passed on %d bytes, %v", payload, len(got), err)
		}
	})
}

// The worker answers every request, whatever its arguments are.
func FuzzParseRemote(f *testing.F) {
	f.Add([]byte(`{"kind":"cloudflare"}`), []byte("192.0.2.0/24\n"))
	f.Add([]byte(`{"kind":"rspamd","ip":"192.0.2.1"}`), []byte(`[{"ip":"192.0.2.1","action":"reject"}]`))
	f.Add([]byte(`{"kind":"other"}`), []byte("x"))
	f.Add([]byte(`{"path":"/etc"}`), []byte("x"))
	f.Add([]byte(`{"kind":"rdap"}`), []byte("<html>"))
	f.Fuzz(func(t *testing.T, payload, body []byte) {
		if !json.Valid(payload) {
			return
		}
		reply, fds := parseRemote(workerproc.Frame{Op: OpParseRemote, Payload: payload}, []*os.File{fuzzFile(t, "body", body)})
		defer func() {
			for _, fd := range fds {
				_ = fd.Close()
			}
		}()
		var res ParseRemoteResult
		if reply.Error == "" && json.Unmarshal(reply.Payload, &res) != nil {
			t.Fatalf("reply %+v", reply)
		}
		if ok := reply.Error == "" && res.Refused == ""; ok != (len(fds) == 1) {
			t.Fatalf("%d descriptors with %+v", len(fds), reply)
		}
		if res.Refused != remotedata.CleanText(res.Refused) {
			t.Fatalf("the daemon rejects the reason %q", res.Refused)
		}
	})
}

func TestRemoteWaitersHonorCancellationAndStop(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	r, err := NewRemoteReader(RemoteConfig{Launch: func(int) workerproc.Launcher {
		return func(ctx context.Context) (workerproc.Process, error) {
			close(entered)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return nil, errors.New("test released launch")
			}
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { close(release); _ = r.Stop() }()
	read := func(ctx context.Context, done chan error) {
		done <- r.Read(ctx, remotedata.Request{Kind: remotedata.KindAbuseIPDB}, strings.NewReader("{}"), func([]byte) error {
			return errors.New("unexpected worker reply")
		})
	}
	first, second := make(chan error, 1), make(chan error, 1)
	go read(t.Context(), first)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("worker launch did not start")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go read(ctx, second)
	until := time.Now().Add(time.Second)
	for r.QueueStatuses(time.Now())["requests"].Depth != 1 {
		if time.Now().After(until) {
			t.Fatal("second request did not queue")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-second:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("queued request: %v", err)
		}
	case <-time.After(time.Second):
		t.Error("canceled request waited for the other launch")
	}
	stopped := make(chan error, 1)
	go func() { stopped <- r.Stop() }()
	select {
	case err := <-stopped:
		if err != nil || !errors.Is(<-first, context.Canceled) {
			t.Errorf("stop did not cancel active request: %v", err)
		}
	case <-time.After(time.Second):
		t.Error("stop waited for launch timeout")
	}
}

func TestRemoteBodyIsSealed(t *testing.T) {
	f, err := bodyFile(strings.NewReader("192.0.2.1\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := checkSealed(f); err != nil {
		t.Fatalf("worker could resize the daemon's input: %v", err)
	}
}

func TestRemoteReadBudgetIncludesSlotWait(t *testing.T) {
	var remaining time.Duration
	r, err := NewRemoteReader(RemoteConfig{Launch: func(int) workerproc.Launcher {
		return func(ctx context.Context) (workerproc.Process, error) {
			deadline, _ := ctx.Deadline()
			remaining = time.Until(deadline)
			return nil, errors.New("test launch")
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Stop() }()
	err = r.Read(t.Context(), remotedata.Request{Kind: remotedata.KindAbuseIPDB}, strings.NewReader("{}"), nil)
	if !errors.Is(err, workerproc.ErrSpawn) || remaining < 40*time.Second || remaining > time.Minute {
		t.Fatalf("worker budget %v, err %v", remaining, err)
	}
}

func TestRemoteReadRefusesCanceledBodies(t *testing.T) {
	r := remoteReader(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	body := strings.NewReader("192.0.2.1")
	err := r.Read(ctx, remotedata.Request{Kind: remotedata.KindThreatFeed}, body, nil)
	if !errors.Is(err, context.Canceled) || int64(body.Len()) != body.Size() {
		t.Errorf("read canceled request: %d bytes left, %v", body.Len(), err)
	}
}
