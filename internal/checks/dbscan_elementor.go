package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

const (
	elementorMetaKey = "_elementor_data"
	// Limit a result to 32 MiB before batch escaping. One large layout
	// must not prevent the server from returning the rows after it.
	elementorPageSize = 8
	maxElementorBytes = 4 << 20
)

// Elementor keeps the rendered layout in post metadata. Its plain-text
// copy in the post body omits scripts. Each blog has its own metadata.
func checkWPElementor(user string, creds wpDBCreds, prefix string) []alert.Finding {
	deadline, stop := creds.rowPageDeadline()
	defer stop()
	parent := creds.queryCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	creds.queryCtx = ctx
	ids, attackerHost, complete := wpElementorMalwareIDs(creds, prefix)
	if !complete {
		markCheckIncomplete(parent, "db_content")
	}
	return wpPostInjectionFindings(user, creds, prefix, wpPostSource{metaKey: elementorMetaKey, attackerHost: attackerHost}, ids)
}

// Both scans and re-checks read by metadata ID. Several rows can name
// one post. A limit by post ID could silently skip the rest of that post.
// It also reports whether any script host carries an attacker marker.
func wpElementorMalwareIDs(creds wpDBCreds, prefix string) (confirmed [][]string, attackerHost, complete bool) {
	creds = creds.withQueryStage("elementor")
	if creds.queryState == nil {
		creds.queryState = new(dbQueryState)
	}
	ctx, state := creds.queryCtx, creds.queryState
	failures := state.failureCount()
	confirmed = make([][]string, len(dbMalwarePatterns))
	complete = true
	var local map[string]bool
	var last uint64
	cursor := ""
	for !state.halted && ctx.Err() == nil {
		rows := runMySQLQuery(creds, fmt.Sprintf(
			"SELECT m.meta_id, m.post_id, CASE WHEN OCTET_LENGTH(m.meta_value) <= %d THEN CAST(m.meta_value AS BINARY) END "+
				"FROM %spostmeta m JOIN %sposts p ON p.ID = m.post_id "+
				"WHERE m.meta_key = '%s' AND p.post_status='publish' AND p.post_type NOT IN (%s)%s ORDER BY m.meta_id LIMIT %d",
			maxElementorBytes, prefix, prefix, elementorMetaKey, nonScannablePostTypesSQLList(), cursor, elementorPageSize))
		if len(rows) > elementorPageSize || state.failureCount() != failures || ctx.Err() != nil {
			return confirmed, attackerHost, false
		}
		if len(rows) != 0 && local == nil {
			local = elementorSiteHosts(creds, prefix)
			if local == nil || state.failureCount() != failures {
				return confirmed, attackerHost, false
			}
		}
		before := last
		for i, row := range rows {
			if ctx.Err() != nil {
				return confirmed, attackerHost, false
			}
			parts := strings.SplitN(row, "\t", 3)
			if len(parts[0]) > 20 {
				complete = false
				continue
			}
			id, err := strconv.ParseUint(parts[0], 10, 64)
			if err != nil || (i != 0 || cursor != "") && id <= last {
				complete = false
				continue
			}
			last = id
			if len(parts) != 3 || len(parts[1]) > 20 || len(parts[2]) > 2*maxElementorBytes {
				complete = false
				continue
			}
			post, err := strconv.ParseUint(parts[1], 10, 64)
			if err != nil {
				complete = false
				continue
			}
			layout := mysqlclient.BatchUnescape(parts[2])
			if strings.TrimSpace(layout) == "" {
				continue // Elementor stores this for a page without widgets.
			}
			hits := make([]bool, len(dbMalwarePatterns))
			marked := false
			if !parseElementorData(ctx, layout, func(text string) {
				marked = matchElementorText(text, local, hits) || marked
			}) {
				complete = false
				continue
			}
			postID := strconv.FormatUint(post, 10)
			for j, hit := range hits {
				if !hit || slices.Contains(confirmed[j], postID) {
					continue
				}
				if len(confirmed[j]) < maxWPPostExamples {
					confirmed[j] = append(confirmed[j], postID)
				} else if marked && !attackerHost && dbMalwarePatterns[j].requiresExternalScript {
					// Keep the first page that explains the higher severity.
					confirmed[j][maxWPPostExamples-1] = postID
				}
			}
			attackerHost = attackerHost || marked
		}
		if len(rows) < elementorPageSize {
			return confirmed, attackerHost, complete && ctx.Err() == nil
		}
		if last <= before {
			return confirmed, attackerHost, false
		}
		cursor = fmt.Sprintf(" AND m.meta_id > %d", last)
	}
	return confirmed, attackerHost, false
}

// An absolute URL for the blog's own assets is common in HTML widgets.
// Compare exact hosts because another account can own a subdomain. Only
// the www name always belongs to the same site.
func elementorSiteHosts(creds wpDBCreds, prefix string) map[string]bool {
	rows := runMySQLQuery(creds, fmt.Sprintf(
		"SELECT LEFT(CAST(option_value AS BINARY), %d) FROM %soptions WHERE option_name IN ('siteurl', 'home') LIMIT 2",
		maxHiddenLinkSiteURLBytes+1, prefix))
	if len(rows) > 2 {
		return nil
	}
	local := make(map[string]bool)
	for _, raw := range rows {
		if len(raw) > 2*maxHiddenLinkSiteURLBytes {
			return nil
		}
		value := mysqlclient.BatchUnescape(raw)
		if len(value) > maxHiddenLinkSiteURLBytes {
			return nil
		}
		if reason, _ := siteURLPoisonReason(raw); reason != "" {
			continue
		}
		if host, ok := absoluteLinkHost(strings.TrimSpace(value)); ok && host != "" {
			local[strings.TrimPrefix(host, "www.")] = true
		}
	}
	return local
}

func matchElementorText(text string, local map[string]bool, hits []bool) (attackerHost bool) {
	lower := strings.ToLower(text)
	for i, mp := range dbMalwarePatterns {
		if hits[i] && !mp.requiresExternalScript || !strings.Contains(lower, mp.candidateToken()) {
			continue
		}
		if !mp.requiresExternalScript {
			hits[i] = mp.confirmed(text, true)
			continue
		}
		for _, address := range scriptSrcURLs(text) {
			_, authority, _ := strings.Cut(address, "//")
			if isSafeScriptDomain(address) || local[strings.TrimPrefix(authorityHost(authority), "www.")] {
				continue
			}
			hits[i] = true
			attackerHost = attackerHost || isAttackerScriptURLInPost(address)
		}
	}
	return attackerHost
}

// Visit decoded string values separately. Joining fields can manufacture a
// tag that no widget contains. Stream tokens instead of building an object
// tree whose size depends on how many small fields the page contains.
func parseElementorData(ctx context.Context, data string, visit func(string)) bool {
	if len(data) > maxElementorBytes || !utf8.ValidString(data) {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(data))
	dec.UseNumber()
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 256 || ctx.Err() != nil {
			return false
		}
		token, err := dec.Token()
		if err != nil {
			return false
		}
		open, container := token.(json.Delim)
		if !container {
			if depth == 0 {
				return false
			}
			if text, ok := token.(string); ok {
				visit(text)
			}
			return true
		}
		for dec.More() {
			if open == '{' {
				if _, err = dec.Token(); err != nil {
					return false
				}
			}
			if !value(depth + 1) {
				return false
			}
		}
		_, err = dec.Token()
		return err == nil
	}
	if !value(0) {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}
