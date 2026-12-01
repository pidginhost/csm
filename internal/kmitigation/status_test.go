package kmitigation

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sync"
	"testing"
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
