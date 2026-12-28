//go:build mysqlintegration

package checks

import "testing"

// The site has a non-default blog prefix, several metadata rows per post,
// and enough harmless widgets to put the only unknown host on a later page.
func TestElementorPublishedPagesOnServer(t *testing.T) {
	creds, db := newCMSServerSite(t, `
		CREATE TABLE wp_7_posts (
			ID bigint unsigned PRIMARY KEY, post_status varchar(20), post_type varchar(20),
			post_content longtext, post_content_filtered longtext);
		CREATE TABLE wp_7_postmeta (
			meta_id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, post_id bigint unsigned NOT NULL,
			meta_key varchar(255), meta_value longtext, KEY post_id (post_id), KEY meta_key (meta_key(191)));
		CREATE TABLE wp_7_options (option_name varchar(191) UNIQUE, option_value longtext);
		INSERT INTO wp_7_options VALUES ('home', 'https://shop.example.org'), ('siteurl', 'https://cms.example.org');
		INSERT INTO wp_7_posts VALUES (42, 'publish', 'page', 'Welcome', ''), (43, 'draft', 'page', '', ''),
			(44, 'publish', 'revision', '', ''), (45, 'publish', 'page', '', '');`)
	add := func(id int, key, value string) {
		t.Helper()
		if _, err := db.Exec("INSERT INTO wp_7_postmeta (post_id, meta_key, meta_value) VALUES (?, ?, ?)", id, key, value); err != nil {
			t.Fatal(err)
		}
	}
	for range 25 {
		add(45, "_elementor_data", elementorKnown)
	}
	for _, id := range []int{43, 44, 99} {
		add(id, "_elementor_data", elementorUnknown)
	}
	add(45, "_other_data", elementorUnknown)
	add(42, "_elementor_data", elementorLocal)
	add(42, "_elementor_data", elementorUnknown)
	scan := func(wantFindings int, wantIncomplete bool) {
		t.Helper()
		ctx, incomplete := withIncompleteCheckCollector(t.Context())
		creds.queryCtx, creds.queryState = ctx, new(dbQueryState)
		found := checkWPPosts("olga", creds, "wp_7_")
		if creds.queryState.failed || incomplete.contains("db_content") != wantIncomplete ||
			len(found) != wantFindings || len(found) == 1 && (found[0].Check != "db_post_injection" ||
			detailField(found[0].Details, "Affected post IDs") != "42" || detailField(found[0].Details, "Pattern") != "<script") {
			t.Errorf("query failures=%v, incomplete=%t, findings=%v", creds.queryState.failures, incomplete.contains("db_content"), found)
		}
	}
	scan(1, false)
	if _, err := db.Exec("UPDATE wp_7_postmeta SET meta_value=? WHERE post_id=42", elementorLocal); err != nil {
		t.Fatal(err)
	}
	scan(0, false)
	// A row over the limit must leave the check incomplete without
	// preventing later rows from being scanned.
	execCleanupSQL(t, db, `INSERT INTO wp_7_postmeta (post_id, meta_key, meta_value) VALUES
		(45, '_elementor_data', CONCAT('["', REPEAT('a', 4194304), '"]'))`)
	add(42, "_elementor_data", elementorUnknown)
	scan(1, true)
}
