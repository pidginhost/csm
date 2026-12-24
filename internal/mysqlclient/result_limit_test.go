package mysqlclient

import (
	"context"
	"database/sql/driver"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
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
	if got, err := query(2500); !errors.Is(err, ErrResultTooLarge) || got != nil {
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
	if got, err := collectRows(rows, 5000); !errors.Is(err, ErrResultTooLarge) {
		t.Errorf("%d empty rows, err = %v", len(got), err)
	}
}

func TestBatchEscapeAtLimit(t *testing.T) {
	const input = "a\nb"
	if got, err := mysqlBatchEscape(input, 4); err != nil || got != "a\\nb" {
		t.Errorf("exact limit returned %q, %v", got, err)
	}
	if got, err := mysqlBatchEscape(input, 3); !errors.Is(err, ErrResultTooLarge) || got != "" {
		t.Errorf("over limit returned %q, %v", got, err)
	}
}

// A row that already exceeds the budget should not allocate an escaped copy.
func TestOversizedQueryFieldRejectedBeforeEscaping(t *testing.T) {
	db := openBatchDB(t, [][]driver.Value{{strings.Repeat("\n", 1<<20)}})
	defer func() { _ = db.Close() }()
	// The second budget admits the raw field, but not its escaped form.
	for _, limit := range []int{128, (1 << 20) + 128} {
		allocs := testing.AllocsPerRun(3, func() {
			rows, err := db.QueryContext(t.Context(), "SELECT value")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rows.Close() }()
			if got, err := collectRows(rows, limit); got != nil || !errors.Is(err, ErrResultTooLarge) {
				t.Fatalf("got %d rows, err = %v", len(got), err)
			}
		})
		if allocs > 40 {
			t.Errorf("oversized field took %.0f allocations with budget %d", allocs, limit)
		}
	}
}

func TestQueryConnectionReadBudget(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	conn := newQueryConn(ctx, client, 4, cancel)
	defer func() { _ = conn.Close() }()
	go func() { _, _ = server.Write([]byte("abcdx")) }()
	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	if err != nil || n != 4 || string(buf[:n]) != "abcd" {
		t.Fatalf("read %d bytes, err = %v", n, err)
	}
	if n, err = conn.Read(buf); n != 0 || !errors.Is(err, ErrResultTooLarge) {
		t.Fatalf("read %d bytes over the limit, err = %v", n, err)
	}
}

func TestQueryCancellationStopsDrain(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	conn := newQueryConn(ctx, client, 4, cancel)
	defer func() { _ = conn.Close() }()
	done := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); done <- err }()
	cancel(nil)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled drain succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled query kept reading")
	}
}

func TestConcurrentConnectionReadsShareBudget(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	conn := newQueryConn(ctx, client, 4, cancel)
	defer func() { _ = conn.Close() }()
	var wg sync.WaitGroup
	var sizes [2]int
	for i := range sizes {
		wg.Go(func() {
			n, err := conn.Read(make([]byte, 4))
			if err != nil && !errors.Is(err, ErrResultTooLarge) {
				t.Error(err)
			}
			sizes[i] = n
		})
	}
	go func() { _, _ = server.Write([]byte("abcdefgh")) }()
	wg.Wait()
	if sizes[0]+sizes[1] != 4 || !errors.Is(context.Cause(ctx), ErrResultTooLarge) {
		t.Fatalf("read sizes %v, cause %v", sizes, context.Cause(ctx))
	}
}
