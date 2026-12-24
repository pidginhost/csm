package mysqlclient

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
)

// An account can point its site at a server that answers without end.
func TestQueryResultIsBounded(t *testing.T) {
	row := []driver.Value{strings.Repeat("a", 1000), nil}
	db := openBatchDB(t, [][]driver.Value{row, row, row})
	defer func() { _ = db.Close() }()
	query := func(limit int) ([]string, error) {
		rows, err := db.QueryContext(context.Background(), "SELECT value")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		return collectRows(rows, limit)
	}
	if got, err := query(4000); err != nil || len(got) != 3 {
		t.Errorf("%d rows below the limit, err = %v", len(got), err)
	}
	if got, err := query(2500); !errors.Is(err, errResultTooLarge) || got != nil {
		t.Errorf("%d rows past the limit, err = %v", len(got), err)
	}
	// Empty rows cost memory as well.
	empty := make([][]driver.Value, 1000)
	for i := range empty {
		empty[i] = []driver.Value{""}
	}
	db2 := openBatchDB(t, empty)
	defer func() { _ = db2.Close() }()
	rows, err := db2.QueryContext(context.Background(), "SELECT value")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	if got, err := collectRows(rows, 5000); !errors.Is(err, errResultTooLarge) {
		t.Errorf("%d empty rows, err = %v", len(got), err)
	}
}
