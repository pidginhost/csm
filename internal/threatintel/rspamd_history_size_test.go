package threatintel

import (
	"io"
	"strings"
	"testing"
)

func TestRspamdHistoryOfManyLargeRows(t *testing.T) {
	row := `{"ip":"192.0.2.7","action":"reject","score":9,"unix_time":1,"symbols":{"A":{"options":["` + strings.Repeat("x", 20_000) + `"]}}}`
	rows := "[" + strings.TrimSuffix(strings.Repeat(row+",", 200), ",") + "]"
	for name, body := range map[string]string{"list": rows, "rows": `{"nrows":200,"rows":` + rows + `}`} {
		got, err := decodeRspamdHistory(strings.NewReader(body))
		if err != nil || len(got) != 200 || got[199].IP != "192.0.2.7" || got[199].Action != "reject" || got[199].Score != 9 {
			t.Errorf("%s: %d rows, err = %v", name, len(got), err)
		}
	}
}

func TestRspamdHistoryShapes(t *testing.T) {
	const row = `{"sender_ip":"192.0.2.7"}`
	for body, want := range map[string]int{
		`null`: 0, `{}`: 0, `[]`: 0, `{"rows":null}`: 0, `{"x":{"rows":[1]},"rows":[` + row + `]}`: 1,
		`{"rows":[` + row + `],"history":[` + row + `],"DATA":[` + row + `]}`: 3,
	} {
		if got, err := decodeRspamdHistory(strings.NewReader(body)); err != nil || len(got) != want {
			t.Errorf("%s: %d rows, err = %v", body, len(got), err)
		}
	}
	for _, body := range []string{``, `1`, `"rows"`, `{"rows":{}}`, `{"rows":[1]}`, `[` + row, `{"rows":[` + row + `]`} {
		if got, err := decodeRspamdHistory(strings.NewReader(body)); err == nil {
			t.Errorf("%s: %d rows and no error", body, len(got))
		}
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

func TestRspamdHistoryStaysBounded(t *testing.T) {
	_, err := decodeRspamdHistory(io.MultiReader(strings.NewReader(`{"rows":[`), endless{}))
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("err = %v", err)
	}
	rows := "[" + strings.TrimSuffix(strings.Repeat("{},", rspamdMaxHistoryRows), ",")
	if got, err := decodeRspamdHistory(strings.NewReader(rows + "]")); err != nil || len(got) != rspamdMaxHistoryRows {
		t.Errorf("at the row limit: %d rows, err = %v", len(got), err)
	}
	if got, err := decodeRspamdHistory(strings.NewReader(rows + ",{}]")); err == nil || got != nil {
		t.Errorf("past the row limit: %d rows, err = %v", len(got), err)
	}
}

func TestRspamdHistoryValidatesWholeResponse(t *testing.T) {
	const list = `[{"ip":"192.0.2.7"}]`
	for _, tail := range []io.Reader{
		strings.NewReader(" {}"), strings.NewReader("!"), endless{},
	} {
		got, err := decodeRspamdHistory(io.MultiReader(strings.NewReader(list), tail))
		if err == nil || got != nil {
			t.Errorf("accepted a prefix of the reply: %v, %v", got, err)
		}
	}
	padded := io.MultiReader(strings.NewReader(list), io.LimitReader(endless{}, rspamdMaxHistoryBytes-int64(len(list))))
	if got, err := decodeRspamdHistory(padded); err != nil || len(got) != 1 {
		t.Errorf("at the byte limit: %v, %v", got, err)
	}
}

func TestRspamdHistoryDoesNotDoubleCountRepeatedFields(t *testing.T) {
	const body = `{"rows":[{"action":"reject"}],"ROWS":[{"action":"no action"}],"data":[{}],"data":null}`
	if got, err := decodeRspamdHistory(strings.NewReader(body)); err != nil || len(got) != 1 || got[0].Action != "no action" {
		t.Errorf("want only the final value of each field, got %v, %v", got, err)
	}
}
