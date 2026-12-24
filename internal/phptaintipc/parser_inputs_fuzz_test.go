package phptaintipc

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/phptaint"
	"github.com/pidginhost/csm/internal/workerproc"
)

func FuzzWorkerPayload(f *testing.F) {
	report := func(r phptaint.Report) []byte {
		frame, err := EncodePayload(OpAnalyze, AnalyzeResult{Report: r})
		if err != nil {
			f.Fatal(err)
		}
		return frame.Payload
	}
	found := report(phptaint.Report{Status: phptaint.StatusAnalyzed, TotalResults: 1, Results: []phptaint.Result{{
		Source: "curl_exec", Identifiers: []string{"$a"}, Sink: "eval", Basis: phptaint.BasisLiteral, ResolutionOffset: -1,
	}}})
	f.Add(found)
	f.Add(bytes.Replace(found, []byte(`,"ResolutionOffset":-1`), nil, 1))
	f.Add(bytes.Replace(found, []byte(`"ResolutionOffset":-1`), []byte(`"ResolutionOffset":null`), 1))
	f.Add(found[:len(found)-3])
	f.Add(report(phptaint.Report{Status: phptaint.StatusParseError, Reason: "parse error"}))
	f.Add([]byte(`{"report":{"Status":0,"status":1}}`))
	f.Add([]byte(`{"source":"PD9waHA="}`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, payload []byte) {
		stale := AnalyzeResult{Report: phptaint.Report{Reason: "stale"}}
		result := stale
		if err := DecodePayload(workerproc.Frame{Payload: payload}, &result); err != nil {
			if !reflect.DeepEqual(result, stale) {
				t.Fatalf("refused reply left %+v", result)
			}
		} else {
			// A missing offset must not pass for the first byte.
			var wire struct {
				Report struct {
					Results []struct{ ResolutionOffset *int }
				}
			}
			if err := json.Unmarshal(payload, &wire); err != nil {
				t.Fatal(err)
			}
			for i, r := range wire.Report.Results {
				if r.ResolutionOffset == nil || *r.ResolutionOffset != result.Report.Results[i].ResolutionOffset {
					t.Fatalf("result %d of %s became %+v", i, payload, result.Report.Results[i])
				}
			}
			requireSamePayload(t, result, &AnalyzeResult{})
		}

		args := AnalyzeArgs{Source: []byte("stale")}
		if err := DecodePayload(workerproc.Frame{Payload: payload}, &args); err != nil {
			if string(args.Source) != "stale" {
				t.Fatalf("refused request left %q", args.Source)
			}
		} else {
			requireSamePayload(t, args, &AnalyzeArgs{})
		}
	})
}

// requireSamePayload sends an accepted value once more and expects it back.
func requireSamePayload(t *testing.T, value, into any) {
	t.Helper()
	first, err := EncodePayload(OpAnalyze, value)
	if err != nil {
		t.Fatalf("accepted %+v cannot be sent: %v", value, err)
	}
	if err = DecodePayload(first, into); err != nil {
		t.Fatalf("%s refused: %v", first.Payload, err)
	}
	second, err := EncodePayload(OpAnalyze, into)
	if err != nil || !bytes.Equal(first.Payload, second.Payload) {
		t.Fatalf("%s came back as %s: %v", first.Payload, second.Payload, err)
	}
}
