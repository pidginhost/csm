package yaraworker

import (
	"encoding/json"
	"testing"
)

func FuzzWorkerRuleCount(f *testing.F) {
	for _, payload := range []string{`{"rule_count":12}`, `{"rule_count":-1}`, `{"rule_count":null}`, `{}`, `{"rule_count":1} {}`, `[`} {
		f.Add([]byte(payload))
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		count, err := decodeRuleCount(payload)
		if err != nil {
			if count != 0 {
				t.Errorf("refused reply gave %d rules", count)
			}
			return
		}
		if count < 0 || !json.Valid(payload) {
			t.Errorf("%d rules from %q", count, payload)
		}
	})
}
