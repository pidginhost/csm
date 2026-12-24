package checks

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/netutil"
	"github.com/pidginhost/csm/internal/state"
)

// wpMyISAMQuery lists every MyISAM table on the server in one catalogue read.
// It carries no tenant-supplied names; installs are matched in Go.
const wpMyISAMQuery = "SELECT TABLE_SCHEMA, TABLE_NAME, COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0), @@port, @@socket " +
	"FROM information_schema.TABLES WHERE ENGINE = 'MyISAM' AND TABLE_TYPE = 'BASE TABLE'"

const wpMyISAMListedTables = 10

type wpMyISAMTable struct {
	name  string
	bytes int64
}

// wpMyISAMScope is one set of WordPress tables: a database and table prefix,
// with every install configured to use it.
type wpMyISAMScope struct {
	schema   string
	prefix   string
	installs []wpMyISAMInstall
	tables   []wpMyISAMTable
}

type wpMyISAMInstall struct {
	wpInstall
	host string
}

// CheckWPMyISAM reports WordPress installs whose tables still use MyISAM.
// MyISAM locks the whole table for every write, so a burst of uncached
// requests queues behind those locks until it holds every database connection
// the account may open; InnoDB locks rows instead.
// The runner enforces a 60-minute throttle via checkThrottleMin.
func CheckWPMyISAM(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	if !perfEnabled(cfg) {
		return nil
	}

	scopes := make(map[string]*wpMyISAMScope)
	prefixesBySchema := make(map[string][]string)
	unresolvedAccounts := make(map[string]bool)
	unresolvedSchemas := make(map[string]bool)
	for _, in := range wpInstalls(ctx, "perf_wp_myisam") {
		if ctx.Err() != nil {
			return nil
		}
		creds, complete := readWPMyISAMConfig(ctx, in.ConfigPath)
		if !complete {
			markSiteUnread(ctx, "perf_wp_myisam", in.DocRoot)
			if creds.dbName != "" {
				unresolvedSchemas[creds.dbName] = true
			} else {
				unresolvedAccounts[in.Account] = true
			}
			continue
		}
		prefix := creds.tablePrefix
		if !wpDBHostIsLocal(creds.dbHost) {
			continue
		}
		// Every readable install claims its prefix, reported or not, so a
		// table is never attributed to a sibling with a shorter prefix.
		key := creds.dbName + "\x00" + prefix
		scope, seen := scopes[key]
		if !seen {
			scope = &wpMyISAMScope{schema: creds.dbName, prefix: prefix}
			scopes[key] = scope
		}
		scope.installs = append(scope.installs, wpMyISAMInstall{wpInstall: in, host: creds.dbHost})
	}
	if len(scopes) == 0 {
		return nil
	}

	rows, err := mysqlclient.RootQuery(ctx, wpMyISAMQuery)
	if err != nil {
		markCheckIncomplete(ctx, "perf_wp_myisam")
		return nil
	}
	if len(rows) == 0 {
		return nil
	}
	metadata := strings.Split(rows[0], "\t")
	if len(metadata) != 5 {
		markCheckIncomplete(ctx, "perf_wp_myisam")
		return nil
	}
	port, err := strconv.ParseUint(metadata[3], 10, 16)
	if err != nil {
		markCheckIncomplete(ctx, "perf_wp_myisam")
		return nil
	}
	socket := mysqlclient.BatchUnescape(metadata[4])
	for _, scope := range scopes {
		matched := scope.installs[:0]
		for _, in := range scope.installs {
			if wpMyISAMEndpointMatches(in.host, port, socket) {
				matched = append(matched, in)
			}
		}
		scope.installs = matched
		if len(matched) > 0 {
			prefixesBySchema[scope.schema] = append(prefixesBySchema[scope.schema], scope.prefix)
		}
	}
	for _, line := range rows {
		fields := strings.Split(line, "\t")
		if len(fields) != 5 {
			markCheckIncomplete(ctx, "perf_wp_myisam")
			continue
		}
		schema := mysqlclient.BatchUnescape(fields[0])
		table := mysqlclient.BatchUnescape(fields[1])
		owner := ""
		var scope *wpMyISAMScope
		for _, prefix := range prefixesBySchema[schema] {
			if strings.HasPrefix(table, prefix) && (scope == nil || len(prefix) > len(owner)) {
				owner = prefix
				scope = scopes[schema+"\x00"+owner]
			}
		}
		if scope == nil {
			continue
		}
		size, _ := strconv.ParseInt(fields[2], 10, 64)
		scope.tables = append(scope.tables, wpMyISAMTable{name: table, bytes: size})
	}

	var findings []alert.Finding
	for _, scope := range scopes {
		if len(scope.tables) == 0 {
			continue
		}
		// An unreadable sibling may own a longer prefix. Its account's
		// readable configs cannot establish ownership until it can be read.
		ambiguous := unresolvedSchemas[scope.schema]
		for _, in := range scope.installs {
			ambiguous = ambiguous || unresolvedAccounts[in.Account]
		}
		if ambiguous {
			for _, in := range scope.installs {
				markSiteUnread(ctx, "perf_wp_myisam", in.DocRoot)
			}
			continue
		}
		if in, ok := wpMyISAMReportedInstall(scope.installs); ok {
			findings = append(findings, newWPMyISAMFinding(scope, in))
		}
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Details < findings[j].Details })
	return findings
}

// wpMyISAMReportedInstall picks the install a finding names. A dormant root
// and a suspended account serve no traffic, so their tables cannot queue
// requests; the same tables used by a live root are still reported.
func wpMyISAMReportedInstall(installs []wpMyISAMInstall) (wpInstall, bool) {
	var live []wpInstall
	for _, in := range installs {
		if in.Served == notServed || accountSuspended(in.Account) {
			continue
		}
		live = append(live, in.wpInstall)
	}
	if len(live) == 0 {
		return wpInstall{}, false
	}
	sort.Slice(live, func(i, j int) bool { return live[i].ConfigPath < live[j].ConfigPath })
	return live[0], true
}

func newWPMyISAMFinding(scope *wpMyISAMScope, in wpInstall) alert.Finding {
	tables := scope.tables
	sort.Slice(tables, func(i, j int) bool {
		if tables[i].bytes != tables[j].bytes {
			return tables[i].bytes > tables[j].bytes
		}
		return tables[i].name < tables[j].name
	})
	var total int64
	names := make([]string, 0, wpMyISAMListedTables)
	for i, t := range tables {
		total += t.bytes
		if i < wpMyISAMListedTables {
			names = append(names, t.name)
		}
	}
	list := strings.Join(names, ", ")
	if more := len(tables) - len(names); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	owner := in.Account
	if owner == "" {
		owner = in.DocRoot
	}
	roots := make([]string, len(scope.installs))
	for i, install := range scope.installs {
		roots[i] = install.DocRoot
	}
	return alert.Finding{
		CoverageScope: state.SiteScopes(roots...),
		Severity:      alert.Warning,
		Check:         "perf_wp_myisam",
		Message:       fmt.Sprintf("WordPress tables use MyISAM for %s", owner),
		Details: fmt.Sprintf(
			"Database: %s, prefix: %s, MyISAM tables: %d (%s): %s. File: %s - "+
				"convert them to InnoDB after a backup; MyISAM locks the whole table on every write",
			scope.schema, scope.prefix, len(tables), humanBytes(total), list, in.ConfigPath,
		),
		// Sizes and table membership change; identity is the database and prefix.
		DedupKey:  fmt.Sprintf("db=%q prefix=%q", scope.schema, scope.prefix),
		Timestamp: time.Now(),
	}
}

// wpDBHostIsLocal reports whether a wp-config.php DB_HOST names this server.
// WordPress accepts host, host:port and host:/socket. The catalogue read only
// sees the local server, where a schema with the same name as a remote
// database is a different database, often a copy left behind by a migration.
func wpDBHostIsLocal(host string) bool {
	h, _, _, ok := wpMyISAMDBHost(host)
	if !ok {
		return false
	}
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || netutil.IsHostAddress(h))
}

func wpMyISAMEndpointMatches(host string, serverPort uint64, serverSocket string) bool {
	h, port, socket, ok := wpMyISAMDBHost(host)
	if !ok {
		return false
	}
	// mysqli uses a Unix socket for localhost, even if a port is given.
	// A socket argument with a TCP hostname does not change the transport.
	if h == "localhost" {
		return socket == "" || filepath.Clean(socket) == filepath.Clean(serverSocket)
	}
	return port == serverPort
}

func wpMyISAMDBHost(host string) (name string, port uint64, socket string, ok bool) {
	h := strings.TrimSpace(host)
	// WordPress peels off a socket before parsing the host and optional port.
	if pos := strings.Index(h, ":/"); pos >= 0 {
		socket, h = h[pos+1:], h[:pos]
	}
	h = strings.ToLower(h)
	port = 3306
	var suffix string
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return "", 0, "", false
		}
		suffix, h = h[end+1:], h[1:end]
		if !strings.Contains(h, ":") || net.ParseIP(h) == nil {
			return "", 0, "", false
		}
	} else if strings.Count(h, ":") == 1 {
		pos := strings.IndexByte(h, ':')
		suffix, h = h[pos:], h[:pos]
	}
	if suffix != "" {
		if !strings.HasPrefix(suffix, ":") {
			return "", 0, "", false
		}
		var err error
		port, err = strconv.ParseUint(suffix[1:], 10, 16)
		if err != nil || port == 0 {
			return "", 0, "", false
		}
	}
	return h, port, socket, true
}
