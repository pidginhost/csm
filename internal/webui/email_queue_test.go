package webui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// withEximProbe swaps the exim probes for the test. It also clears the cached
// queue listing, before and after, so no test reads another's listing.
func withEximProbe(t *testing.T, lookPath func(string) (string, error), run func(context.Context, string, ...string) ([]byte, error)) {
	t.Helper()
	oldLook, oldRun := eximLookPath, eximRun
	eximLookPath, eximRun = lookPath, run
	clearQueueDetail()
	t.Cleanup(func() {
		eximLookPath, eximRun = oldLook, oldRun
		clearQueueDetail()
	})
}

func clearQueueDetail() {
	queueDetail.Lock()
	defer queueDetail.Unlock()
	queueDetail.state = queueDetailState{}
}

// The daemon serves this API from inside ProtectSystem=strict, where exim
// cannot open its own log and aborts. Calling it directly made the dashboard
// report an empty queue on every request.
func TestEximQueueSizeRunsOutsideTheSandbox(t *testing.T) {
	var gotName string
	var gotArgs []string
	withEximProbe(t,
		func(string) (string, error) { return "/usr/bin/systemd-run", nil },
		func(_ context.Context, name string, args ...string) ([]byte, error) {
			gotName, gotArgs = name, args
			return []byte("29\n"), nil
		})

	size, ok := eximQueueSize()

	if !ok || size != 29 {
		t.Fatalf("queue size = (%d, %v), want (29, true)", size, ok)
	}
	if gotName != "/usr/bin/systemd-run" {
		t.Errorf("probe ran %q directly; it must go through systemd-run", gotName)
	}
	if !strings.HasSuffix(strings.Join(gotArgs, " "), "exim -bpc") {
		t.Errorf("argv = %v, want it to end with the exim queue count", gotArgs)
	}
}

// Reporting zero for a queue that could not be read is indistinguishable from a
// healthy empty queue, which is exactly how this blind spot stayed hidden.
func TestEximQueueSizeReportsUnknownWhenProbeFails(t *testing.T) {
	withEximProbe(t,
		func(string) (string, error) { return "", exec.ErrNotFound },
		func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("exit status 1")
		})

	size, ok := eximQueueSize()

	if ok {
		t.Fatalf("a failed probe must not report a queue depth, got %d", size)
	}
}

func TestEximQueueDetailsRunsOutsideTheSandbox(t *testing.T) {
	var commands []string
	withEximProbe(t,
		func(string) (string, error) { return "/usr/bin/systemd-run", nil },
		func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name != "/usr/bin/systemd-run" {
				t.Fatalf("direct command: %s %v", name, args)
			}
			_, cmd, _ := strings.Cut(strings.Join(args, " "), "-- ")
			if cmd != "/bin/true" {
				commands = append(commands, cmd)
			}
			if cmd == "exim -bpc" {
				return []byte("0\n"), nil
			}
			return nil, nil
		})

	if msgs, ok := eximQueueDetails(); !ok || len(msgs) != 0 {
		t.Errorf("confirmed empty listing = %v, %v", msgs, ok)
	}
	if len(commands) != 2 || commands[0] != "exim -bp" || commands[1] != "exim -bpc" {
		t.Errorf("commands = %v, want the wrapped exim listing and count", commands)
	}
}

func TestEximQueueDetailsRejectsSilentUnit(t *testing.T) {
	world := newEximWorld(t)
	world.add(qMid, worldMessage{frozen: true})
	withEximProbe(t, world.lookPath, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if args[len(args)-1] == "-bp" {
			return nil, nil
		}
		return world.run(ctx, name, args...)
	})
	q := queueSnapshot(time.Now())
	if q.Unavailable || q.Size != 1 || !q.DetailUnavailable {
		t.Errorf("snapshot from a silent listing = %+v, want one message with unknown details", q)
	}
}

func TestAPIEmailStatsSerializesUnavailableQueue(t *testing.T) {
	withEximProbe(t,
		func(string) (string, error) { return "", exec.ErrNotFound },
		func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("exit status 1")
		})
	s := newTestServer(t, "tok")
	s.cfg.Firewall = &firewall.FirewallConfig{}
	w := httptest.NewRecorder()

	s.apiEmailStats(w, httptest.NewRequest("GET", "/api/v1/email/stats", nil))

	var resp emailStatsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.QueueUnavailable {
		t.Fatalf("failed queue probe serialized as available: %+v", resp)
	}
}
