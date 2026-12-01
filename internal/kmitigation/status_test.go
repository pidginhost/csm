package kmitigation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/pidginhost/csm/internal/metrics"
)

func resetStatusesForTest(t *testing.T) {
	t.Helper()
	statusMu.Lock()
	statuses = map[string]statusRecord{}
	statusMu.Unlock()
	t.Cleanup(func() {
		statusMu.Lock()
		statuses = map[string]statusRecord{}
		statusMu.Unlock()
	})
}

func TestRecordAndStatuses(t *testing.T) {
	resetStatusesForTest(t)
	b := Entry{ID: "b-entry", CVEs: []string{"CVE-2026-0002"}}
	a := Entry{ID: "a-entry", CVEs: []string{"CVE-2026-0001"}}
	Record(b, Resolution{Mode: ModeBlock}, func() uint64 { return 7 })
	Record(a, Resolution{Mode: ModeOff, Reason: "livepatched by KernelCare"}, nil)

	want := []Status{
		{ID: "a-entry", CVEs: []string{"CVE-2026-0001"}, Mode: ModeOff, Reason: "livepatched by KernelCare"},
		{ID: "b-entry", CVEs: []string{"CVE-2026-0002"}, Mode: ModeBlock, Events: 7},
	}
	if got := Statuses(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Statuses = %+v, want %+v", got, want)
	}

	Record(b, Resolution{Mode: ModeDetect, Reason: "observe mode"}, nil)
	got := Statuses()
	if len(got) != 2 || got[1].Mode != ModeDetect || got[1].Reason != "observe mode" || got[1].Events != 0 {
		t.Fatalf("re-record did not replace b-entry: %+v", got)
	}
}

func TestStatusesEventsReadAtCallTime(t *testing.T) {
	resetStatusesForTest(t)
	var n uint64
	Record(Entry{ID: "x"}, Resolution{Mode: ModeDetect}, func() uint64 { return n })
	n = 3
	if got := Statuses()[0].Events; got != 3 {
		t.Fatalf("Events = %d, want 3", got)
	}
}

func TestStatusesEmptyIsNonNil(t *testing.T) {
	resetStatusesForTest(t)
	got := Statuses()
	if got == nil {
		t.Fatal("Statuses() = nil, want empty slice")
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "[]" {
		t.Fatalf("json = %s, want []", raw)
	}
}

func TestStatusesCopyCVEs(t *testing.T) {
	resetStatusesForTest(t)
	e := Entry{ID: "x", CVEs: []string{"CVE-2026-0001"}}
	Record(e, Resolution{Mode: ModeBlock}, nil)
	Statuses()[0].CVEs[0] = "mutated"
	if got := Statuses()[0].CVEs[0]; got != "CVE-2026-0001" {
		t.Fatalf("caller mutation leaked into registry: %q", got)
	}
}

func TestRecordSetsModeGauge(t *testing.T) {
	resetStatusesForTest(t)
	e := Entry{ID: "gauge-entry"}
	Record(e, Resolution{Mode: ModeBlock}, nil)
	assertModeGauge(t, e.ID, ModeBlock)
	Record(e, Resolution{Mode: ModeOff, Reason: "disabled by config"}, nil)
	assertModeGauge(t, e.ID, ModeOff)
}

func assertModeGauge(t *testing.T, id string, active Mode) {
	t.Helper()
	for _, m := range []Mode{ModeOff, ModeDetect, ModeBlock} {
		want := 0.0
		if m == active {
			want = 1
		}
		if got := modeMetric().With(id, string(m)).Value(); got != want {
			t.Errorf("csm_kernel_mitigation_mode{id=%q,mode=%q} = %v, want %v", id, m, got, want)
		}
	}
}

func TestRecordConcurrent(t *testing.T) {
	resetStatusesForTest(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 50 {
				Record(Entry{ID: fmt.Sprintf("e%d", i)}, Resolution{Mode: ModeDetect}, func() uint64 { return uint64(j) })
				_ = Statuses()
			}
		}()
	}
	wg.Wait()
	if got := len(Statuses()); got != 8 {
		t.Fatalf("len(Statuses) = %d, want 8", got)
	}
}

func TestRecordOwnsEntryCVEs(t *testing.T) {
	resetStatusesForTest(t)
	entry := Entry{ID: "owned", CVEs: []string{"CVE-2026-0001"}}
	Record(entry, Resolution{Mode: ModeDetect}, nil)
	entry.CVEs[0] = "changed"
	if got := Statuses()[0].CVEs[0]; got != "CVE-2026-0001" {
		t.Fatalf("recorded CVE = %q", got)
	}
}

func TestModeScrapeDuringUpdates(t *testing.T) {
	resetStatusesForTest(t)
	entry := Entry{ID: "scrape"}
	Record(entry, Resolution{Mode: ModeDetect}, nil)
	done := make(chan struct{})
	var writers sync.WaitGroup
	for _, mode := range []Mode{ModeDetect, ModeBlock} {
		writers.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
					Record(entry, Resolution{Mode: mode}, nil)
				}
			}
		})
	}
	defer func() { close(done); writers.Wait() }()
	for range 500 {
		var out bytes.Buffer
		if err := metrics.WriteOpenMetrics(&out); err != nil {
			t.Fatal(err)
		}
		active := 0
		for line := range strings.SplitSeq(out.String(), "\n") {
			if strings.HasPrefix(line, `csm_kernel_mitigation_mode{id="scrape",`) && strings.HasSuffix(line, " 1") {
				active++
			}
		}
		if active != 1 {
			t.Fatalf("scrape has %d active modes for one entry", active)
		}
	}
}

// Event counters belong to the monitor. Reading one must not hold up a
// concurrent update to the registry.
func TestStatusesReleasesLockBeforeReadingEvents(t *testing.T) {
	resetStatusesForTest(t)
	entry := Entry{ID: "replaced"}
	Record(entry, Resolution{Mode: ModeDetect}, func() uint64 {
		if !statusMu.TryLock() {
			t.Fatal("status lock held while reading the event counter")
		}
		statusMu.Unlock()
		Record(entry, Resolution{Mode: ModeOff, Reason: "stopped"}, nil)
		return 12
	})
	if st := Statuses()[0]; st.Mode != ModeDetect || st.Events != 12 {
		t.Fatalf("first snapshot = %+v", st)
	}
	if st := Statuses()[0]; st.Mode != ModeOff || st.Events != 0 {
		t.Fatalf("next snapshot = %+v", st)
	}
}

func TestRecordLoadFailure(t *testing.T) {
	resetStatusesForTest(t)
	e := Entry{ID: "x", CVEs: []string{"CVE-2026-0001"}}
	RecordLoadFailure(e, errors.New("verifier said no"))
	st := Statuses()[0]
	if st.Mode != ModeOff || st.Reason != "load failed: verifier said no" || !st.Failed {
		t.Fatalf("status = %+v", st)
	}
	Record(e, Resolution{Mode: ModeOff, Reason: "disabled by config"}, nil)
	if Statuses()[0].Failed {
		t.Fatal("a later record kept the failure flag")
	}
}

// Each snapshot must contain either the complete failure or the active state.
func TestRecordLoadFailureIsAtomic(t *testing.T) {
	resetStatusesForTest(t)
	e := Entry{ID: "x"}
	err := errors.New("boom")
	ready := make(chan struct{})
	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Go(func() {
		RecordLoadFailure(e, err)
		close(ready)
		for {
			select {
			case <-stop:
				return
			default:
				Record(e, Resolution{Mode: ModeDetect}, nil)
				RecordLoadFailure(e, err)
			}
		}
	})
	defer func() { close(stop); writer.Wait() }()
	<-ready
	for range 2000 {
		st := Statuses()[0]
		active := st.Mode == ModeDetect && st.Reason == "" && !st.Failed
		failed := st.Mode == ModeOff && st.Reason == "load failed: boom" && st.Failed
		if !active && !failed {
			t.Fatalf("observed a partial state: %+v", st)
		}
	}
}
