package reporting

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseActionDefaultsToChallenge(t *testing.T) {
	if ParseAction("off") != ActionOff {
		t.Fatal("off")
	}
	if ParseAction("block_if_local_corroborated") != ActionBlockIfLocalCorroborated {
		t.Fatal("block")
	}
	if ParseAction("challenge") != ActionChallenge || ParseAction("bogus") != ActionChallenge {
		t.Fatal("default must be challenge")
	}
}

func TestDecideFirebreakAlwaysIgnores(t *testing.T) {
	in := DecisionInput{Found: true, Score: 100, Protected: true, LocallyCorroborated: true}
	if d := Decide(in, ActionBlockIfLocalCorroborated, 50); d != DecisionIgnore {
		t.Fatalf("protected IP got %v, want Ignore", d)
	}
}

func TestDecideNotFoundIgnores(t *testing.T) {
	if d := Decide(DecisionInput{Found: false, Score: 90}, ActionChallenge, 50); d != DecisionIgnore {
		t.Fatalf("got %v, want Ignore", d)
	}
}

func TestDecideOffIgnores(t *testing.T) {
	if d := Decide(DecisionInput{Found: true, Score: 90}, ActionOff, 50); d != DecisionIgnore {
		t.Fatalf("got %v, want Ignore", d)
	}
}

func TestDecideChallengeByDefault(t *testing.T) {
	// Present, high score, but action is challenge -> challenge, never block.
	if d := Decide(DecisionInput{Found: true, Score: 95, LocallyCorroborated: true}, ActionChallenge, 50); d != DecisionChallenge {
		t.Fatalf("got %v, want Challenge", d)
	}
}

func TestDecideBlockNeedsLocalCorroborationAndThreshold(t *testing.T) {
	// block_if_local_corroborated:
	// - no local corroboration -> challenge
	if d := Decide(DecisionInput{Found: true, Score: 95, LocallyCorroborated: false}, ActionBlockIfLocalCorroborated, 50); d != DecisionChallenge {
		t.Fatalf("no local corroboration got %v, want Challenge", d)
	}
	// - corroborated but below threshold -> challenge
	if d := Decide(DecisionInput{Found: true, Score: 40, LocallyCorroborated: true}, ActionBlockIfLocalCorroborated, 50); d != DecisionChallenge {
		t.Fatalf("below threshold got %v, want Challenge", d)
	}
	// - corroborated and at/above threshold -> block
	if d := Decide(DecisionInput{Found: true, Score: 50, LocallyCorroborated: true}, ActionBlockIfLocalCorroborated, 50); d != DecisionBlock {
		t.Fatalf("corroborated+threshold got %v, want Block", d)
	}
}

func TestCentralStoreRefreshAndLookup(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	snapBytes, _ := MarshalScoredSnapshot(sampleSnapshot())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeSigned(w, priv, snapBytes, "snapshot")
	}))
	defer srv.Close()

	cs := NewCentralStore(NewPuller(srv.Client(), srv.URL+"/decisions", hex.EncodeToString(pub)))
	if _, ok := cs.Lookup("203.0.113.5"); ok {
		t.Fatal("empty store should not find IP")
	}
	if err := cs.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if cs.Version() != 7 {
		t.Fatalf("version = %d, want 7", cs.Version())
	}
	if _, ok := cs.Lookup("203.0.113.5"); !ok {
		t.Fatal("IP not found after refresh")
	}
}

func TestCentralStoreRejectsVersionRegression(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v8b, _ := MarshalScoredSnapshot(ScoredSnapshot{Version: 8, Entries: []ScoredEntry{
		{IP: "203.0.113.5", Score: 80, Classes: []Class{ClassBruteforce}, LastSeen: setTS},
	}})
	v5b, _ := MarshalScoredSnapshot(ScoredSnapshot{Version: 5, Entries: []ScoredEntry{
		{IP: "203.0.113.9", Score: 70, Classes: []Class{ClassBruteforce}, LastSeen: setTS},
	}})
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			writeSigned(w, priv, v8b, "snapshot")
			return
		}
		writeSigned(w, priv, v5b, "snapshot") // rolled back / hostile
	}))
	defer srv.Close()

	cs := NewCentralStore(NewPuller(srv.Client(), srv.URL+"/decisions", hex.EncodeToString(pub)))
	if err := cs.Refresh(context.Background()); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	if err := cs.Refresh(context.Background()); err != ErrSetVersionGap {
		t.Fatalf("regression refresh err = %v, want ErrSetVersionGap", err)
	}
	if cs.Version() != 8 {
		t.Fatalf("version = %d, want 8 (regression rejected)", cs.Version())
	}
	if _, ok := cs.Lookup("203.0.113.9"); ok {
		t.Fatal("rolled-back entry was applied")
	}
}

func TestCentralStoreRefreshVersionGapFallsBackToFullPull(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	baseBytes, _ := MarshalScoredSnapshot(sampleSnapshot())
	fullBytes, _ := MarshalScoredSnapshot(ScoredSnapshot{Version: 8, Entries: []ScoredEntry{
		{IP: "203.0.113.9", Score: 88, Classes: []Class{ClassBruteforce}, LastSeen: setTS},
	}})
	gapDiffBytes, _ := MarshalScoredDiff(ScoredDiff{
		FromVersion: 99,
		ToVersion:   100,
		Added: []ScoredEntry{
			{IP: "203.0.113.10", Score: 90, Classes: []Class{ClassBruteforce}, LastSeen: setTS},
		},
	})

	var sinceSeen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sinceSeen = append(sinceSeen, r.URL.Query().Get("since"))
		switch len(sinceSeen) {
		case 1:
			writeSigned(w, priv, baseBytes, "snapshot")
		case 2:
			writeSigned(w, priv, gapDiffBytes, "diff")
		default:
			writeSigned(w, priv, fullBytes, "snapshot")
		}
	}))
	defer srv.Close()

	cs := NewCentralStore(NewPuller(srv.Client(), srv.URL+"/decisions", hex.EncodeToString(pub)))
	if err := cs.Refresh(context.Background()); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	if err := cs.Refresh(context.Background()); err != nil {
		t.Fatalf("gap fallback refresh: %v", err)
	}

	if want := []string{"", "7", ""}; len(sinceSeen) != len(want) {
		t.Fatalf("since sequence = %v, want %v", sinceSeen, want)
	} else {
		for i := range want {
			if sinceSeen[i] != want[i] {
				t.Fatalf("since sequence = %v, want %v", sinceSeen, want)
			}
		}
	}
	if cs.Version() != 8 {
		t.Fatalf("version = %d, want 8", cs.Version())
	}
	if _, ok := cs.Lookup("203.0.113.9"); !ok {
		t.Fatal("fallback snapshot IP not found")
	}
}

// A central database restored from a backup can publish a version again with
// other content, so a signed diff names the cached version but does not fit.
func TestCentralStoreRefreshRecoversFromDiffThatDoesNotFit(t *testing.T) {
	entry := func(ip string) []ScoredEntry {
		return []ScoredEntry{{IP: ip, Score: 88, Classes: []Class{ClassBruteforce}, LastSeen: setTS}}
	}
	for name, diff := range map[string]ScoredDiff{
		"removes an unknown address": {FromVersion: 7, ToVersion: 8, Removed: []string{"203.0.113.77"}},
		"adds a known address":       {FromVersion: 7, ToVersion: 8, Added: entry(sampleSnapshot().Entries[0].IP)},
		"changes an unknown address": {FromVersion: 7, ToVersion: 8, Changed: entry("203.0.113.77")},
	} {
		t.Run(name, func(t *testing.T) {
			pub, priv, _ := ed25519.GenerateKey(rand.Reader)
			baseBytes, _ := MarshalScoredSnapshot(sampleSnapshot())
			diffBytes, ok := MarshalScoredDiff(diff)
			if !ok {
				t.Fatal("the diff is not valid")
			}
			fullBytes, _ := MarshalScoredSnapshot(ScoredSnapshot{Version: 8, Entries: entry("203.0.113.9")})
			pulls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				pulls++
				switch {
				case pulls == 1:
					writeSigned(w, priv, baseBytes, "snapshot")
				case r.URL.Query().Get("since") != "":
					writeSigned(w, priv, diffBytes, "diff")
				default:
					writeSigned(w, priv, fullBytes, "snapshot")
				}
			}))
			defer srv.Close()

			cs := NewCentralStore(NewPuller(srv.Client(), srv.URL+"/decisions", hex.EncodeToString(pub)))
			for range 2 {
				if err := cs.Refresh(context.Background()); err != nil {
					t.Fatalf("refresh: %v", err)
				}
			}
			if _, ok := cs.Lookup("203.0.113.9"); !ok || cs.Version() != 8 || pulls != 3 {
				t.Fatalf("version = %d after %d pulls, want the full list at version 8 after 3", cs.Version(), pulls)
			}
		})
	}
}

// Data that is malformed or not signed is never a reason to pull again.
func TestCentralStoreRefreshDoesNotRetryRefusedDiff(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	baseBytes, _ := MarshalScoredSnapshot(sampleSnapshot())
	diffBytes, _ := MarshalScoredDiff(ScoredDiff{FromVersion: 7, ToVersion: 8, Removed: []string{"203.0.113.77"}})
	for name, tc := range map[string]struct {
		key     ed25519.PrivateKey
		payload []byte
		want    error
	}{
		"malformed": {priv, []byte(`{"from_version":7`), ErrSetInvalid},
		"wrong key": {otherKey, diffBytes, ErrSetSignature},
	} {
		t.Run(name, func(t *testing.T) {
			pulls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if pulls++; pulls == 1 {
					writeSigned(w, priv, baseBytes, "snapshot")
					return
				}
				writeSigned(w, tc.key, tc.payload, "diff")
			}))
			defer srv.Close()
			cs := NewCentralStore(NewPuller(srv.Client(), srv.URL+"/decisions", hex.EncodeToString(pub)))
			if err := cs.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := cs.Refresh(context.Background()); err != tc.want || pulls != 2 || cs.Version() != 7 {
				t.Fatalf("err = %v, pulls = %d, version = %d", err, pulls, cs.Version())
			}
		})
	}
}

func TestCentralStoreRefreshRejectsSnapshotRollback(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	baseBytes, _ := MarshalScoredSnapshot(sampleSnapshot())
	oldBytes, _ := MarshalScoredSnapshot(ScoredSnapshot{Version: 6, Entries: []ScoredEntry{
		{IP: "203.0.113.8", Score: 60, Classes: []Class{ClassBruteforce}, LastSeen: setTS},
	}})

	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			writeSigned(w, priv, baseBytes, "snapshot")
			return
		}
		writeSigned(w, priv, oldBytes, "snapshot")
	}))
	defer srv.Close()

	cs := NewCentralStore(NewPuller(srv.Client(), srv.URL+"/decisions", hex.EncodeToString(pub)))
	if err := cs.Refresh(context.Background()); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	if err := cs.Refresh(context.Background()); err != ErrSetVersionGap {
		t.Fatalf("rollback refresh err = %v, want ErrSetVersionGap", err)
	}
	if cs.Version() != 7 {
		t.Fatalf("version = %d, want cached version 7", cs.Version())
	}
	if _, ok := cs.Lookup("203.0.113.8"); ok {
		t.Fatal("rolled-back snapshot replaced the cached set")
	}
}

func TestCentralStoreConcurrentRefreshCannotRegress(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v8b, _ := MarshalScoredSnapshot(ScoredSnapshot{Version: 8, Entries: []ScoredEntry{
		{IP: "203.0.113.8", Score: 80, Classes: []Class{ClassBruteforce}, LastSeen: setTS},
	}})
	v9b, _ := MarshalScoredSnapshot(ScoredSnapshot{Version: 9, Entries: []ScoredEntry{
		{IP: "203.0.113.9", Score: 90, Classes: []Class{ClassBruteforce}, LastSeen: setTS},
	}})

	var calls atomic.Uint64
	firstStarted := make(chan struct{})
	secondStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch calls.Add(1) {
		case 1:
			close(firstStarted)
			select {
			case <-releaseFirst:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
			return signedSetResponse(req, priv, v8b), nil
		case 2:
			close(secondStarted)
			return signedSetResponse(req, priv, v9b), nil
		default:
			t.Fatalf("unexpected refresh request %d", calls.Load())
			return nil, nil
		}
	})}

	cs := NewCentralStore(NewPuller(client, "https://central.example/decisions", hex.EncodeToString(pub)))
	base := sampleSnapshot()
	cs.state.Store(&centralState{snapshot: base, set: NewSet(base)})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	slowErr := make(chan error, 1)
	go func() { slowErr <- cs.Refresh(ctx) }()
	waitForSignal(t, firstStarted)

	fastErr := make(chan error, 1)
	go func() { fastErr <- cs.Refresh(ctx) }()
	waitForSignal(t, secondStarted)
	if err := waitForRefresh(t, fastErr); err != nil {
		t.Fatalf("fast refresh: %v", err)
	}
	if cs.Version() != 9 {
		t.Fatalf("version after fast refresh = %d, want 9", cs.Version())
	}

	close(releaseFirst)
	if err := waitForRefresh(t, slowErr); err != ErrSetVersionGap {
		t.Fatalf("stale refresh err = %v, want ErrSetVersionGap", err)
	}
	if cs.Version() != 9 {
		t.Fatalf("version after stale refresh = %d, want 9", cs.Version())
	}
	if _, ok := cs.Lookup("203.0.113.8"); ok {
		t.Fatal("stale version 8 entry replaced newer cache")
	}
	if _, ok := cs.Lookup("203.0.113.9"); !ok {
		t.Fatal("newer version 9 entry was lost")
	}
}

func signedSetResponse(req *http.Request, priv ed25519.PrivateKey, payload []byte) *http.Response {
	sig := ed25519.Sign(priv, payload)
	h := make(http.Header)
	h.Set("X-CSM-Signature", "ed25519="+hex.EncodeToString(sig))
	h.Set("X-CSM-Kind", "snapshot")
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     h,
		Body:       io.NopCloser(bytes.NewReader(payload)),
		Request:    req,
	}
}

func waitForSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for refresh request")
	}
}

func waitForRefresh(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for refresh")
		return nil
	}
}

// A refused pull keeps the verified set and is not retried as a full pull.
func TestCentralRefreshUnauthorizedKeepsSetWithoutRetry(t *testing.T) {
	setPub, setPriv, _ := ed25519.GenerateKey(rand.Reader)
	node, _ := goldenNode()
	snapBytes, _ := MarshalScoredSnapshot(sampleSnapshot())
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		if requests == 1 {
			writeSigned(w, setPriv, snapBytes, "snapshot")
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()
	store := NewCentralStore(NewSignedPuller(srv.Client(), srv.URL+"/decisions", hex.EncodeToString(setPub), node, nil))
	if err := store.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := store.Version()
	if err := store.Refresh(context.Background()); !errors.Is(err, ErrPullUnauthorized) {
		t.Fatalf("refresh = %v, want ErrPullUnauthorized", err)
	}
	if requests != 2 || store.Version() != want {
		t.Fatalf("requests=%d version=%d, want 2 requests and version %d kept", requests, store.Version(), want)
	}
}

// A version gap retries once as a full pull, signed with a fresh nonce.
func TestCentralGapRetrySignsAfresh(t *testing.T) {
	setPub, setPriv, _ := ed25519.GenerateKey(rand.Reader)
	node, nodePub := goldenNode()
	first := ScoredSnapshot{Version: 1, Entries: []ScoredEntry{{IP: "203.0.113.5", Score: 80, Classes: []Class{ClassBruteforce}, LastSeen: setTS}}}
	firstBytes, _ := MarshalScoredSnapshot(first)
	gapBytes, _ := MarshalScoredDiff(ScoredDiff{FromVersion: 5, ToVersion: 6})
	full := first
	full.Version = 6
	fullBytes, _ := MarshalScoredSnapshot(full)
	var nonces, queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonces = append(nonces, requireSignedPull(t, r, node, nodePub))
		queries = append(queries, r.URL.RawQuery)
		switch len(nonces) {
		case 1:
			writeSigned(w, setPriv, firstBytes, "snapshot")
		case 2:
			writeSigned(w, setPriv, gapBytes, "diff")
		default:
			writeSigned(w, setPriv, fullBytes, "snapshot")
		}
	}))
	defer srv.Close()
	store := NewCentralStore(NewSignedPuller(srv.Client(), srv.URL+"/decisions", hex.EncodeToString(setPub), node, func() time.Time { return pullClock }))
	for range 2 {
		if err := store.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if store.Version() != 6 || len(nonces) != 3 || queries[1] != "since=1" || queries[2] != "" || nonces[1] == nonces[2] {
		t.Fatalf("version=%d queries=%q nonces=%q", store.Version(), queries, nonces)
	}
}
