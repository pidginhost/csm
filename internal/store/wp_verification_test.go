package store

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"
	"time"
)

func TestWPVerificationPersistsAttemptsAndRecovery(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	paths := map[string]string{"/home/alice/site": "alice"}
	fail := map[string]WPVerificationResult{"/home/alice/site": {State: "unverified", Reason: "checksum service unavailable"}}
	update := func(when time.Time, results map[string]WPVerificationResult) {
		t.Helper()
		if updateErr := db.UpdateWPVerification("core", when, "", paths, results, true); updateErr != nil {
			t.Fatal(updateErr)
		}
	}
	update(at, fail)
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	update(at, fail) // The same scan's second consumer must not count twice.
	rows, err := db.WPVerification("core")
	if err != nil || rows["/home/alice/site"].Failures != 1 {
		t.Fatalf("reopen or duplicate cycle lost the streak: %+v %v", rows, err)
	}
	update(at.Add(time.Hour), fail)
	rows, err = db.WPVerification("core")
	if err != nil || rows["/home/alice/site"].Failures != 2 {
		t.Fatalf("second cycle not recorded: %+v %v", rows, err)
	}
	update(at.Add(2*time.Hour), map[string]WPVerificationResult{"/home/alice/site": {State: "verified"}})
	update(at.Add(time.Hour), fail) // A late older scan must not undo recovery.
	rows, err = db.WPVerification("core")
	if err != nil || rows["/home/alice/site"].State != "verified" || rows["/home/alice/site"].Failures != 0 {
		t.Fatalf("recovery overwritten: %+v %v", rows, err)
	}
}

func TestWPVerificationPrunesOnlyCompletedDiscoveryScope(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	at := time.Now()
	paths := map[string]string{"/home/alice/site": "alice", "/home/bob/site": "bob"}
	results := map[string]WPVerificationResult{"/home/alice/site": {State: "unverified"}, "/home/bob/site": {State: "verified"}}
	if updateErr := db.UpdateWPVerification("plugins", at, "", paths, results, true); updateErr != nil {
		t.Fatal(updateErr)
	}
	if updateErr := db.UpdateWPVerification("plugins", at.Add(time.Hour), "", nil, nil, false); updateErr != nil {
		t.Fatal(updateErr)
	}
	rows, err := db.WPVerification("plugins")
	if err != nil || len(rows) != 2 {
		t.Fatalf("partial discovery erased coverage: %+v %v", rows, err)
	}
	if updateErr := db.UpdateWPVerification("plugins", at.Add(2*time.Hour), "alice", nil, nil, true); updateErr != nil {
		t.Fatal(updateErr)
	}
	rows, err = db.WPVerification("plugins")
	if err != nil || len(rows) != 1 || rows["/home/bob/site"].State != "verified" {
		t.Fatalf("scoped removal affected other account: %+v %v", rows, err)
	}
}

func TestWPVerificationClosedStoreReportsErrors(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if _, err := db.WPVerification("core"); err == nil {
		t.Fatal("unreadable coverage reported empty")
	}
	if updateErr := db.UpdateWPVerification("core", time.Now(), "", nil, nil, true); updateErr == nil {
		t.Fatal("lost coverage update reported successful")
	}
}

func TestWPVerificationKeepsOnlyRowsOfUnreadDirectories(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const link, below, beside, gone, odd = "/home/alice/shop", "/home/alice/shop/blog", "/home/alice/shop-old", "/home/bob/site", "/home/bob/\xff"
	at := time.Now()
	paths := map[string]string{link: "alice", below: "alice", beside: "alice", gone: "bob"}
	results := make(map[string]WPVerificationResult)
	for path := range paths {
		results[path] = WPVerificationResult{State: "verified"}
	}
	results[gone] = WPVerificationResult{State: "unverified"}
	for i, step := range []struct {
		scope      string
		after      time.Duration
		discovered map[string]string
		unread     []WPDiscoveryGap
		rows       []string
		reported   []string
	}{
		{discovered: paths, rows: []string{link, beside, below, gone}, reported: []string{gone}},
		{after: 2 * time.Hour, unread: []WPDiscoveryGap{{Path: link + "/"}, {Path: odd}}, rows: []string{link, below}, reported: []string{link, odd}},
		// Neither one account nor an older scan replaces what the host scan saw.
		{after: 3 * time.Hour, scope: "bob", rows: []string{link, below}, reported: []string{link, odd}},
		{after: time.Hour, rows: []string{link, below}, reported: []string{link, odd}},
		{after: 4 * time.Hour},
	} {
		if updateErr := db.UpdateWPVerification("plugins", at.Add(step.after), step.scope, step.discovered, results, true, step.unread...); updateErr != nil {
			t.Fatal(updateErr)
		}
		rows, readErr := db.WPVerification("plugins")
		gaps, unreadErr := db.PluginDiscoveryGaps()
		if len(gaps.Skipped) != 0 {
			t.Errorf("read errors reported as search limits: %v", gaps.Skipped)
		}
		if readErr != nil || unreadErr != nil {
			t.Fatal(readErr, unreadErr)
		}
		if got := slices.Sorted(maps.Keys(rows)); !slices.Equal(got, slices.Sorted(slices.Values(step.rows))) {
			t.Errorf("step %d: rows of %q, want %q", i, got, step.rows)
		}
		if got := slices.Sorted(maps.Keys(gaps.Unread)); !slices.Equal(got, step.reported) {
			t.Errorf("step %d: unread %q, want %q", i, got, step.reported)
		}
	}
}

func TestWPVerificationUnreadDirectoryDoesNotDiscardPendingAttempts(t *testing.T) {
	const root = "/home/alice/shop\xff"
	const site, gone, beside = root + "/blog", root + "/old", root + "-old"
	for _, scope := range []string{"", "alice"} {
		t.Run("scope="+scope, func(t *testing.T) {
			db := openTestDB(t)
			start := time.Now()
			update := func(tick int, account string, paths map[string]string, unread ...string) {
				t.Helper()
				results := make(map[string]WPVerificationResult)
				for path := range paths {
					results[path] = WPVerificationResult{State: "unverified"}
				}
				var gaps []WPDiscoveryGap
				for _, path := range unread {
					gaps = append(gaps, WPDiscoveryGap{Path: path})
				}
				if err := db.UpdateWPVerification("plugins", start.Add(time.Duration(tick)*time.Minute), account, paths, results, true, gaps...); err != nil {
					t.Fatal(err)
				}
			}

			// A site removed before the gap must stay gone. During the gap,
			// discovery proves absence only outside the unread tree.
			update(2, "alice", nil)
			update(4, scope, nil, root)
			update(6, "", nil, root+"/blog", gone)
			update(3, "", map[string]string{site: "alice", beside: "alice"})
			update(1, "", map[string]string{gone: "alice", site: "alice"})
			rows, err := db.WPVerification("plugins")
			if err != nil || len(rows) != 1 || rows[site].Failures != 1 || !rows[site].AttemptAt.Equal(start.Add(3*time.Minute)) {
				t.Fatalf("wrong pending or removed sites: %+v, %v", rows, err)
			}
			update(7, "", map[string]string{site: "alice"})
			rows, err = db.WPVerification("plugins")
			if err != nil || rows[site].Failures != 2 {
				t.Fatalf("lost failure streak across unread discoveries: %+v, %v", rows, err)
			}
		})
	}
}

func TestWPVerificationLateHostPreservesUnreadAccountHistory(t *testing.T) {
	db := openTestDB(t)
	const site, other = "/home/alice/site", "/home/bob/site"
	at := time.Now()
	if err := db.UpdateWPVerification("plugins", at, "", map[string]string{site: "alice", other: "bob"},
		map[string]WPVerificationResult{site: {State: "verified"}, other: {State: "verified"}}, true); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateWPVerification("plugins", at.Add(2*time.Minute), "alice", nil, nil, true, WPDiscoveryGap{Path: site}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateWPVerification("plugins", at.Add(time.Minute), "", nil, nil, true, WPDiscoveryGap{Path: "/home/bob/shop"}); err != nil {
		t.Fatal(err)
	}
	rows, err := db.WPVerification("plugins")
	if err != nil || len(rows) != 1 || rows[site].State != "verified" || !rows[site].AttemptAt.Equal(at) {
		t.Errorf("late host erased newer scoped evidence: %+v, %v", rows, err)
	}
	gaps, err := db.PluginDiscoveryGaps()
	if err != nil || !maps.Equal(gaps.Unread, map[string]bool{"/home/bob/shop": true}) {
		t.Errorf("scoped gaps replaced host gaps: %v, %v", gaps, err)
	}
}

func TestWPVerificationWideningUnreadRootKeepsEarlierRemovalTimes(t *testing.T) {
	db := openTestDB(t)
	const home = "/home/alice"
	const shop, blog = home + "/shop", home + "/blog"
	at := time.Now()
	if err := db.UpdateWPVerification("plugins", at.Add(time.Minute), "", nil, nil, true, WPDiscoveryGap{Path: shop}); err != nil {
		t.Fatal(err)
	}
	for i, child := range []string{blog, home + "/new"} {
		if err := db.UpdateWPVerification("plugins", at.Add(time.Duration(i+2)*time.Minute), "", nil, nil, true, WPDiscoveryGap{Path: home}, WPDiscoveryGap{Path: child}); err != nil {
			t.Fatal(err)
		}
	}
	paths := map[string]string{shop: "alice", blog: "alice"}
	if err := db.UpdateWPVerification("plugins", at, "", paths, map[string]WPVerificationResult{
		shop: {State: "verified"}, blog: {State: "verified"},
	}, true); err != nil {
		t.Fatal(err)
	}
	rows, err := db.WPVerification("plugins")
	if err != nil || len(rows) != 1 || rows[shop].State != "verified" {
		t.Fatalf("wider gap lost a pending site or revived a removed one: %v, %v", rows, err)
	}
	gaps, err := db.PluginDiscoveryGaps()
	if err != nil || !maps.Equal(gaps.Unread, map[string]bool{home: true, home + "/new": true}) {
		t.Fatalf("cached gaps include former directories: %v, %v", gaps, err)
	}
	// The account can supply new unread names under the same gap forever.
	// Only the shop has an earlier boundary than the rest of the account.
	var saved wpVerificationState
	if err := json.Unmarshal([]byte(db.GetMetaString(verificationPrefix+"plugins")), &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Prior[""]) != 2 {
		t.Errorf("accumulated redundant discovery times: %v", saved.Prior)
	}
}

func TestWPVerificationSkippedSubtreeKeepsItsOwnBoundary(t *testing.T) {
	db := openTestDB(t)
	const root = "/home/alice/site\xff"
	const hidden, read = root + "/blog", root + "/shop"
	start := time.Now()
	update := func(tick int, paths map[string]string, results map[string]WPVerificationResult, gaps ...WPDiscoveryGap) {
		t.Helper()
		if err := db.UpdateWPVerification("plugins", start.Add(time.Duration(tick)*time.Minute), "", paths, results, true, gaps...); err != nil {
			t.Fatal(err)
		}
	}
	skip := WPDiscoveryGap{Path: root + "/", SkippedFrom: root}
	update(2, nil, nil, skip)
	update(4, nil, nil, WPDiscoveryGap{Path: root})
	update(1, map[string]string{root: "alice", hidden: "alice"}, map[string]WPVerificationResult{
		root: {State: "unverified"}, hidden: {State: "unverified"},
	})
	rows, err := db.WPVerification("plugins")
	if err != nil || len(rows) != 1 || rows[hidden].Failures != 1 {
		t.Fatalf("older scan restored the missing parent or lost a child: %v, %v", rows, err)
	}
	update(5, map[string]string{read: "alice"}, map[string]WPVerificationResult{read: {State: "verified"}}, skip)
	gaps, err := db.PluginDiscoveryGaps()
	if err != nil || !maps.Equal(gaps.Skipped, map[string]string{root + "/": root}) ||
		!maps.Equal(gaps.Discovered, map[string]bool{read: true}) || len(gaps.Unread) != 0 {
		t.Errorf("cache changed a limit into a read failure or lost a direct probe: %+v, %v", gaps, err)
	}
	// A later interrupted scan found the old site but never ran its
	// inventory. It cannot certify the previous list in the skipped tree.
	if updateErr := db.UpdateWPVerification("plugins", start.Add(6*time.Minute), "alice", map[string]string{hidden: "alice"}, nil, false); updateErr != nil {
		t.Fatal(updateErr)
	}
	gaps, err = db.PluginDiscoveryGaps()
	if err != nil || !maps.Equal(gaps.Discovered, map[string]bool{read: true}) {
		t.Errorf("unattempted site credited on cache reuse: %+v, %v", gaps, err)
	}
	update(7, map[string]string{hidden: "alice"}, map[string]WPVerificationResult{hidden: {State: "unverified"}}, skip)
	gaps, err = db.PluginDiscoveryGaps()
	if err != nil || !maps.Equal(gaps.Unread, map[string]bool{hidden: true}) {
		t.Errorf("new read failure lost inside a skipped folder: %+v, %v", gaps, err)
	}
}

func TestWPVerificationSkippedAliasRetiresOnlyItsOwnRow(t *testing.T) {
	const root, alias = "/home/alice/site", "/home/alice/www"
	const child = alias + "/blog"
	db := openTestDB(t)
	at := time.Now()
	skip := WPDiscoveryGap{Path: "/home/alice/", SkippedFrom: "/home/alice"}
	if err := db.UpdateWPVerification("plugins", at, "", map[string]string{root: "alice"},
		map[string]WPVerificationResult{root: {State: "verified", Aliases: [][]byte{[]byte(alias)}}}, true, skip); err != nil {
		t.Fatal(err)
	}
	// A scan already in flight can finish under the old path. Its child
	// went unseen by the newer scan and still owns that attempt.
	if err := db.UpdateWPVerification("plugins", at.Add(-time.Minute), "", map[string]string{alias: "alice", child: "alice"},
		map[string]WPVerificationResult{alias: {State: "unverified"}, child: {State: "unverified"}}, true); err != nil {
		t.Fatal(err)
	}
	rows, err := db.WPVerification("plugins")
	if err != nil || len(rows) != 2 || rows[child].Failures != 1 || rows[root].State != "verified" {
		t.Errorf("unexpected rows after a late verification: %v, %v", rows, err)
	}
}
