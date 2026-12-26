package checks

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

const largeHiddenBlock = `<div style="left:-9999px"><a href="https://spam.example/">x</a></div>`

// largeHiddenValue puts block between two stretches of visible markup, each
// longer than the sample CSM reads from an end of the value.
func largeHiddenValue(block string) string {
	half := strings.Repeat(`<p style="color:red"><a href="/about">visible</a></p>`, maxHiddenLinkValueBytes/50)
	return half + block + half
}

// scanLargeHiddenRow serves one large value the way the database would: the
// candidate query returns its key and size, and full returns the whole value.
func scanLargeHiddenRow(t *testing.T, table, value string, full func(string) []string) ([]alert.Finding, bool, int) {
	t.Helper()
	fullReads := 0
	prev := runMySQLQuery
	runMySQLQuery = func(_ wpDBCreds, query string) []string {
		if strings.Contains(query, "'full'") {
			fullReads++
			return full(value)
		}
		inOptions := strings.Contains(query, "_options")
		var rows []string
		if inOptions {
			rows = siteRows()
		}
		if inOptions == (table == "options") {
			key := "7\t\t\t"
			if inOptions {
				key = "big\twidget_text\t\t\t"
			}
			rows = append(rows, key+strconv.Itoa(len(value))+"\tbig")
		}
		return rows
	}
	t.Cleanup(func() { runMySQLQuery = prev })
	ctx, incomplete := withIncompleteCheckCollector(context.Background())
	creds := wpDBCreds{dbHost: "localhost", dbName: "wp", dbUser: "u", queryCtx: ctx}
	findings := checkWPHiddenLinks("alice", creds, "wp_")
	return findings, incomplete.contains("db_content"), fullReads
}

func fullHiddenRow(value string) []string {
	return []string{fmt.Sprintf("%d\t%s\tfull", len(value), value)}
}

func TestCheckWPHiddenLinks_ReadsLargeValueInFull(t *testing.T) {
	for _, table := range []string{"options", "posts"} {
		t.Run(table, func(t *testing.T) {
			findings, incomplete, _ := scanLargeHiddenRow(t, table, largeHiddenValue(largeHiddenBlock), fullHiddenRow)
			if len(findings) != 1 || !strings.Contains(findings[0].Details, "spam.example") {
				t.Fatalf("block in the middle of a large value not reported: %+v", findings)
			}
			if incomplete {
				t.Error("a value read in full left the scan incomplete")
			}
			findings, incomplete, _ = scanLargeHiddenRow(t, table, largeHiddenValue(""), fullHiddenRow)
			if len(findings) != 0 || incomplete {
				t.Errorf("clean large value: findings=%+v incomplete=%v", findings, incomplete)
			}
		})
	}
}

func TestCheckWPHiddenLinks_UnreadLargeValueStaysIncomplete(t *testing.T) {
	for name, full := range map[string]func(string) []string{
		"gone or grown": func(string) []string { return nil },
		"short read":    func(v string) []string { return []string{fmt.Sprintf("%d\t%s\tfull", len(v), v[:len(v)-1])} },
		"malformed":     func(v string) []string { return []string{v} },
		// A site can point CSM at a server that ignores the size it asked for.
		"larger than declared": func(v string) []string { return fullHiddenRow(v + v) },
	} {
		t.Run(name, func(t *testing.T) {
			if _, incomplete, _ := scanLargeHiddenRow(t, "options", largeHiddenValue(""), full); !incomplete {
				t.Error("unread value reported as a complete scan")
			}
		})
	}
	t.Run("over the value limit", func(t *testing.T) {
		value := strings.Repeat("x", maxHiddenLinkFullBytes+1)
		_, incomplete, reads := scanLargeHiddenRow(t, "options", value, fullHiddenRow)
		if !incomplete || reads != 0 {
			t.Errorf("incomplete=%v reads=%d, want an incomplete scan without a transfer", incomplete, reads)
		}
	})
}

func TestHiddenLinkRows_LargeValuesShareOneBudget(t *testing.T) {
	size := maxHiddenLinkFullBytes
	fits := maxHiddenLinkFullTotal / size
	value := strings.Repeat("x", size)
	prev := runMySQLQuery
	t.Cleanup(func() { runMySQLQuery = prev })
	reads := 0
	runMySQLQuery = func(_ wpDBCreds, query string) []string {
		if strings.Contains(query, "'full'") {
			reads++
			return fullHiddenRow(value)
		}
		var rows []string
		for id := range fits + 1 {
			rows = append(rows, fmt.Sprintf("%d\t\t\t%d\tbig", id+1, size))
		}
		return rows
	}
	ctx, incomplete := withIncompleteCheckCollector(context.Background())
	hiddenLinkPostRows(wpDBCreds{queryCtx: ctx}, "wp_")
	if reads != fits || !incomplete.contains("db_content") {
		t.Errorf("reads=%d incomplete=%v, want %d reads and an incomplete scan", reads, incomplete.contains("db_content"), fits)
	}
}

// A row can be selected by its ends and again by its size. It is read once.
func TestHiddenLinkRows_LargeValueSelectedTwiceIsReadOnce(t *testing.T) {
	value := largeHiddenBlock + largeHiddenValue("")
	prev := runMySQLQuery
	t.Cleanup(func() { runMySQLQuery = prev })
	reads := 0
	runMySQLQuery = func(_ wpDBCreds, query string) []string {
		if strings.Contains(query, "'full'") {
			reads++
			return fullHiddenRow(value)
		}
		return []string{hiddenLinkPostBatchRow("7", value), fmt.Sprintf("7\t\t\t%d\tbig", len(value))}
	}
	ctx, incomplete := withIncompleteCheckCollector(context.Background())
	rows := hiddenLinkPostRows(wpDBCreds{queryCtx: ctx}, "wp_")
	if reads != 1 || len(rows) != 1 || rows[0].markup != value || incomplete.contains("db_content") {
		t.Errorf("reads=%d rows=%d incomplete=%v", reads, len(rows), incomplete.contains("db_content"))
	}
}

// A row that cannot be read in full keeps what its ends show.
func TestHiddenLinkRows_UnreadLargeValueKeepsItsSamples(t *testing.T) {
	value := largeHiddenBlock + largeHiddenValue("")
	prev := runMySQLQuery
	t.Cleanup(func() { runMySQLQuery = prev })
	runMySQLQuery = func(_ wpDBCreds, query string) []string {
		if strings.Contains(query, "'full'") {
			return nil
		}
		return []string{hiddenLinkPostBatchRow("7", value)}
	}
	ctx, incomplete := withIncompleteCheckCollector(context.Background())
	rows := hiddenLinkPostRows(wpDBCreds{queryCtx: ctx}, "wp_")
	if len(rows) != 1 || len(hiddenOffsiteLinkSamples(rows[0], []string{"shop.example"}).hosts) != 1 {
		t.Errorf("sampled injection lost: %d rows", len(rows))
	}
	if !incomplete.contains("db_content") {
		t.Error("unread middle reported as a complete scan")
	}
}

func TestCheckWPHiddenLinks_ParserLimitsAreIncomplete(t *testing.T) {
	for name, padding := range map[string]string{
		"tokens": strings.Repeat("<b></b>", maxHiddenLinkNodes/2+1),
		"depth":  strings.Repeat("<b>", maxHiddenLinkDepth+1),
	} {
		t.Run(name, func(t *testing.T) {
			value := padding + largeHiddenBlock
			if len(value) > maxHiddenLinkFullBytes {
				t.Fatalf("value of %d bytes is over the read limit", len(value))
			}
			if _, incomplete, reads := scanLargeHiddenRow(t, "options", value, fullHiddenRow); !incomplete || reads != 1 {
				t.Errorf("incomplete=%v reads=%d, want markup past the limit to leave the scan incomplete", incomplete, reads)
			}
		})
	}
}

// Unmatched end tags must not search the whole stack of open elements.
func TestHiddenOffsiteLinks_UnmatchedEndTagsStayLinear(t *testing.T) {
	markup := strings.Repeat("<b>", maxHiddenLinkDepth-10) + strings.Repeat("</i>", maxHiddenLinkNodes-maxHiddenLinkDepth) + largeHiddenBlock
	done := make(chan hiddenLinkHit, 1)
	go func() { done <- hiddenOffsiteLinks(markup, "shop.example") }()
	select {
	case hit := <-done:
		if len(hit.hosts) != 1 {
			t.Errorf("hosts = %v", hit.hosts)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("unmatched end tags made parsing quadratic")
	}
}

func TestHiddenLinkRows_UnionOrder(t *testing.T) {
	value := largeHiddenValue("") + largeHiddenBlock
	for _, table := range []string{"posts", "options"} {
		sample := hiddenLinkPostBatchRow("7", value)
		key := fmt.Sprintf("7\t\t\t%d\tbig", len(value))
		if table == "options" {
			sample = hiddenLinkOptionBatchRow("promo", value)
			key = fmt.Sprintf("big\tpromo\t\t\t%d\tbig", len(value))
		}
		for _, order := range []string{"sample first", "key first"} {
			candidates := []string{sample, key}
			if order == "key first" {
				candidates = []string{key, sample}
			}
			for result, full := range map[string][]string{
				"success":      fullHiddenRow(value),
				"missing":      nil,
				"shrunk":       fullHiddenRow("shorter"),
				"changed":      fullHiddenRow(strings.Repeat("x", len(value))),
				"wrong marker": {fmt.Sprintf("%d\t%s\tpost", len(value), value)},
			} {
				t.Run(table+"/"+order+"/"+result, func(t *testing.T) {
					prev := runMySQLQuery
					t.Cleanup(func() { runMySQLQuery = prev })
					reads := 0
					runMySQLQuery = func(_ wpDBCreds, query string) []string {
						if strings.Contains(query, "'full'") {
							reads++
							return full
						}
						return candidates
					}
					ctx, incomplete := withIncompleteCheckCollector(context.Background())
					creds := wpDBCreds{queryCtx: ctx}
					var rows []hiddenLinkSource
					if table == "options" {
						_, rows = hiddenLinkOptionRows(creds, "wp_")
					} else {
						rows = hiddenLinkPostRows(creds, "wp_")
					}
					if len(rows) != 1 || reads != 1 || incomplete.contains("db_content") != (result != "success") {
						t.Fatalf("rows=%d reads=%d incomplete=%v", len(rows), reads, incomplete.contains("db_content"))
					}
					head, tail := hiddenLinkBatchSamples(value)
					if result == "success" {
						head, tail = value, ""
					}
					if rows[0].markup != head || rows[0].tailMarkup != tail {
						t.Error("did not keep the expected full value or both original samples")
					}
				})
			}
		}
	}
}

func TestCheckWPHiddenLinks_ParserLimitKeepsTail(t *testing.T) {
	value := strings.Repeat("<b>", maxHiddenLinkDepth+1) + strings.Repeat(" ", maxHiddenLinkSampleBytes) + largeHiddenBlock
	findings, incomplete, reads := scanLargeHiddenRow(t, "posts", value, fullHiddenRow)
	if len(findings) != 1 || !incomplete || reads != 1 {
		t.Fatalf("findings=%d incomplete=%v reads=%d", len(findings), incomplete, reads)
	}
}

func TestHiddenOffsiteLinks_ExactParserLimit(t *testing.T) {
	for name, markup := range map[string]string{
		"tokens": strings.Repeat("<b></b>", maxHiddenLinkNodes/2),
		"depth":  strings.Repeat("<b>", maxHiddenLinkDepth) + "</b>",
	} {
		t.Run(name, func(t *testing.T) {
			if hiddenOffsiteLinks(markup, "shop.example").truncated {
				t.Error("markup within parser limits reported incomplete")
			}
		})
	}
}
