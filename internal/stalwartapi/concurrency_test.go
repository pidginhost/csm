package stalwartapi

import (
	"context"
	"sync"
	"testing"
)

// The daemon and its checks share one client.
func TestClientIsSharedByGoroutines(t *testing.T) {
	fake := newFake(t)
	client := fake.client()
	const workers = 16
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			if id, err := client.SessionAccount(context.Background()); err != nil || id != testAccount {
				t.Errorf("account %q, err = %v", id, err)
			}
			if _, err := client.call(context.Background(), "x:Test/get", nil); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.calls) != workers {
		t.Errorf("%d calls, want %d", len(fake.calls), workers)
	}
	for _, call := range fake.calls {
		if call.Args["accountId"] != testAccount {
			t.Errorf("call for account %v", call.Args["accountId"])
		}
	}
}
