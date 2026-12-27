package checks

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// The structural classifier only flags attacker markers (raw IP, abused TLD,
// plaintext HTTP, exfil hosts). A loader on an unremarkable HTTPS host on a
// mainstream TLD never produced a db_options finding, which is exactly the
// shape a careful injection takes. Hosts that are neither known-safe nor
// structurally malicious are reported once, as a Warning, when they first
// appear after the site's baseline.
func TestNewExternalScriptHostsInOptionsReportedOnceAsWarning(t *testing.T) {
	seen := map[string]bool{"widget_text|cdn.vendor.example": true}
	firstSeen := func(option, host string, _ bool) bool {
		key := option + "|" + host
		if seen[key] {
			return false
		}
		seen[key] = true
		return true
	}
	value := `<script src="https://cdn.vendor.example/w.js"></script>` +
		`<script src="https://static.loader-example.com/t.js"></script>` +
		`<script src="https://www.googletagmanager.com/gtm.js"></script>`

	findings := newExternalScriptFindings("alice", wpDBCreds{dbName: "alice_wp"}, "wp_", "widget_text", value, true, maxOptionScriptFindings, firstSeen)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want exactly one for the unseen non-safe host: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Check != "db_options_new_external_script" || f.Severity != alert.Warning {
		t.Fatalf("finding = %s/%s, want db_options_new_external_script/Warning", f.Check, f.Severity)
	}
	if !strings.Contains(f.Details, "Script host: static.loader-example.com") || strings.Contains(f.Details, "Script host: cdn.vendor.example") {
		t.Fatalf("details name the wrong host: %s", f.Details)
	}
	if again := newExternalScriptFindings("alice", wpDBCreds{dbName: "alice_wp"}, "wp_", "widget_text", value, true, maxOptionScriptFindings, firstSeen); len(again) != 0 {
		t.Fatalf("host reported again on the next scan: %+v", again)
	}
}

func TestExternalScriptBaselineWaitsForSuccessfulQuery(t *testing.T) {
	withFreshStore(t)
	sdb := store.Global()
	failure := new(dbQueryState)
	previous := runMySQLQuery
	runMySQLQuery = func(_ wpDBCreds, query string) []string {
		if strings.Contains(query, "option_value LIKE '%<script%src%'") {
			failure.failed = true
		}
		return nil
	}
	t.Cleanup(func() { runMySQLQuery = previous })

	creds := wpDBCreds{dbName: "alice_wp", queryState: failure}
	_ = checkWPOptions("alice", creds, "wp_")
	isNew, err := sdb.MarkExternalScriptSeen(dbContentDedupKey("alice", creds, "wp_"), "widget_text", "cdn.example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if isNew {
		t.Fatal("failed wp_options query incorrectly completed the external-script baseline")
	}
}

// A structurally malicious loader stays on the Critical path and is not
// duplicated as a new-host warning.
func TestNewExternalScriptHostsSkipStructurallyMaliciousLoaders(t *testing.T) {
	value := `<script src="http://203.0.113.9/x.js"></script>`
	findings := newExternalScriptFindings("alice", wpDBCreds{dbName: "alice_wp"}, "wp_", "widget_text", value, true, maxOptionScriptFindings, func(string, string, bool) bool { return true })
	if len(findings) != 0 {
		t.Fatalf("raw-IP loader duplicated as a new-host warning: %+v", findings)
	}
}

// An interrupted scan drops its findings, so the next one must still see the
// hosts it found. A host accepted without a warning stays accepted.
func TestInterruptedScanKeepsNewExternalScripts(t *testing.T) {
	const (
		plain   = `<script src="https://new.example.org/a.js"></script>`
		escaped = `{"html":"<script src=\"https:\/\/old.example.net\/a.js\"><\/script>"}`
	)
	for _, tc := range []struct {
		name    string
		earlier bool
		added   []string
	}{
		{"baselined site", false, []string{plain}},
		{"earlier inventory", true, []string{plain, escaped}},
	} {
		for _, during := range []bool{true, false} {
			name := tc.name + "/after the check"
			if during {
				name = tc.name + "/during the check"
			}
			t.Run(name, func(t *testing.T) {
				st := newCrontabTestStore(t)
				withFreshStore(t)
				if tc.earlier {
					useEarlierScriptInventory(t, externalScriptSiteKey("alice_wp", "wp_"))
				}
				var rows []string
				interrupt := func() {}
				withCapturedQueries(t, func(q string) []string {
					switch {
					case strings.Contains(q, "option_value LIKE '%<script%src%'"):
						return rows
					case during && strings.Contains(q, "option_value LIKE '%<svg%<script%href%'"):
						interrupt()
					}
					return nil
				})
				scan := func(interrupted bool) (hosts []string) {
					parent, cancel := context.WithCancel(context.Background())
					defer cancel()
					interrupt = func() {
						if interrupted {
							cancel()
						}
					}
					returned := make(chan struct{})
					check := namedCheck{"db_content", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
						defer close(returned)
						found := checkWPOptions("alice", wpDBCreds{dbName: "alice_wp", queryCtx: ctx}, "wp_")
						interrupt()
						return found
					}}
					findings, _ := runParallelWithContext(parent, &config.Config{}, st, []namedCheck{check}, "test", false)
					<-returned // an interrupted run leaves its worker behind
					for _, f := range findings {
						hosts = append(hosts, f.Check+" "+detailField(f.Details, "Script host"))
					}
					return hosts
				}
				if !tc.earlier {
					if got := scan(false); len(got) != 0 {
						t.Fatalf("first scan: %q", got)
					}
				}
				for _, value := range tc.added {
					rows = append(rows, "widget_text\t"+value)
				}
				if got := scan(true); len(got) != 0 {
					t.Fatalf("the interrupted scan returned findings: %q", got)
				}
				for _, want := range [][]string{{"db_options_new_external_script new.example.org"}, nil} {
					if got := scan(false); !slices.Equal(got, want) {
						t.Fatalf("after the interruption: %q, want %q", got, want)
					}
				}
			})
		}
	}
}

// The runner accepts a scan's hosts after every check has returned, where no
// time limit applies. One synced write per host would let an account hold back
// the findings of all others.
func TestDeliveredExternalScriptsShareOneWrite(t *testing.T) {
	st := newCrontabTestStore(t)
	withFreshStore(t)
	const blogs, hosts = 3, 5
	added := false
	withCapturedQueries(t, func(q string) []string {
		if !added || !strings.Contains(q, "option_value LIKE '%<script%src%'") {
			return nil
		}
		// No key can hold this host. It must not cost the others their record.
		value := `<script src="https://` + strings.Repeat("a", 40000) + `.example.org/a.js"></script>`
		for i := range hosts {
			value += fmt.Sprintf(`<script src="https://h%d.example.org/a.js"></script>`, i)
		}
		return []string{"widget_text\t" + value}
	})
	scan := func() (found, writes int) {
		returned := 0
		check := namedCheck{"db_content", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			var all []alert.Finding
			for blog := range blogs {
				all = append(all, checkWPOptions("alice", wpDBCreds{dbName: "alice_wp", queryCtx: ctx}, fmt.Sprintf("wp_%d_", blog+2))...)
			}
			returned = store.Global().WriteTxID()
			return all
		}}
		findings, _ := runParallelWithContext(context.Background(), &config.Config{}, st, []namedCheck{check}, "test", false)
		return len(findings), store.Global().WriteTxID() - returned
	}
	if found, _ := scan(); found != 0 {
		t.Fatalf("first scan: %d findings", found)
	}
	added = true
	if found, writes := scan(); found != blogs*(hosts+1) || writes != 1 {
		t.Fatalf("%d findings and %d writes after the check, want %d and 1", found, writes, blogs*(hosts+1))
	}
	if found, _ := scan(); found != blogs {
		t.Fatalf("next scan: %d findings, want only the %d unrecordable hosts", found, blogs)
	}
}
