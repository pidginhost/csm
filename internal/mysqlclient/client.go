// Package mysqlclient wraps the database/sql + go-sql-driver/mysql
// pair for the read-only queries CSM issues against host-local
// MySQL/MariaDB. It replaces the per-call `mysql -e <query>`
// shell-outs across CMS DB scans, performance metrics, and forensic
// dumps so the daemon no longer forks and tears down a child process
// (plus its libc/libmariadbclient relocations) every query.
//
// Two cred modes are supported:
//
//   - Root: implicit, mirrors the historical `mysql` CLI behaviour
//     that reads /root/.my.cnf [client] section when present. RootDB
//     parses that file and returns a *sql.DB pointed at unix-socket
//     auth, falling back to the mysql CLI's root socket-auth default
//     when absent.
//
//   - Per-account: the caller passes explicit user / password / host
//     / dbname / port / socket via DSN. PerAccountQuery opens,
//     runs, closes.
//
// Output shape mirrors the previous `mysql -N -B -e` shell-out: rows
// are returned as []string where each entry is the tab-joined column
// values of one result row, with MySQL batch-mode escaping applied.
// Existing scanner code paths consume this format unchanged.
package mysqlclient

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-sql-driver/mysql"
)

// queryTimeout caps a single SELECT to a defensive 30 s -- well under
// the legacy 2 min CLI cmdTimeout but enough for any realistic CMS
// scan / SHOW STATUS / SHOW PROCESSLIST result.
const queryTimeout = 30 * time.Second

// Creds carries per-account database credentials. Mirrors wpDBCreds in
// internal/checks so callers can pass the same shape without an extra
// adapter type.
type Creds struct {
	User     string
	Password string
	Host     string
	Port     int
	Socket   string
	DBName   string
	// admin keeps CSM's own identity on the socket. Only the root login has it.
	admin bool
}

// dsn returns a go-sql-driver/mysql connection string. Empty Host
// falls back to the Unix socket path the mysql CLI uses on cPanel
// hosts; this matches the historical default when -h was omitted.
func (c Creds) dsn() string {
	return c.driverConfig().FormatDSN()
}

func (c Creds) driverConfig() *mysql.Config {
	cfg := mysql.NewConfig()
	cfg.User = c.User
	cfg.Passwd = c.Password
	cfg.DBName = c.DBName
	// Read timeouts mirror queryTimeout's budget.
	cfg.Timeout = 5 * time.Second
	cfg.ReadTimeout = queryTimeout
	cfg.WriteTimeout = 5 * time.Second
	cfg.Loc = time.Local

	cfg.Net, cfg.Addr = c.networkAddr()
	cfg.DialFunc = c.dialPooled
	return cfg
}

func (c Creds) networkAddr() (string, string) {
	host := strings.TrimSpace(c.Host)
	socket := strings.TrimSpace(c.Socket)
	if strings.HasPrefix(host, "/") {
		return "unix", host
	}
	if name, path, ok := splitHostSocket(host); ok {
		// PHP ignores a socket given with a remote host. Joomla writes unix:/path.
		if name == "unix" || reachedBySocket(name) {
			return "unix", path
		}
		host = name
	}
	if reachedBySocket(host) {
		if socket != "" {
			return "unix", socket
		}
		return "unix", defaultUnixSocket()
	}

	host, port := splitHostPort(host, c.Port)
	return "tcp", net.JoinHostPort(host, strconv.Itoa(port))
}

// reachedBySocket reports whether PHP uses the Unix socket for this host. A
// port, valid or not, does not change that.
func reachedBySocket(host string) bool {
	name, port, _ := strings.Cut(host, ":")
	return !strings.Contains(port, ":") && (name == "" || strings.EqualFold(name, "localhost"))
}

// splitHostSocket splits at the first ":/", as WordPress does.
func splitHostSocket(host string) (string, string, bool) {
	idx := strings.Index(host, ":/")
	if idx < 0 {
		return "", "", false
	}
	return host[:idx], host[idx+1:], true
}

func splitHostPort(host string, fallbackPort int) (string, int) {
	if h, p, err := net.SplitHostPort(host); err == nil {
		if port, perr := strconv.Atoi(p); perr == nil {
			return trimIPv6Brackets(h), port
		}
	}
	if strings.Count(host, ":") == 1 {
		h, p, _ := strings.Cut(host, ":")
		if port, err := strconv.Atoi(p); err == nil {
			return h, port
		}
	}
	if fallbackPort == 0 {
		fallbackPort = 3306
	}
	return trimIPv6Brackets(host), fallbackPort
}

func trimIPv6Brackets(host string) string {
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
}

// defaultUnixSocket returns the first known mysql socket path that
// exists on disk, falling back to the cPanel canonical location.
func defaultUnixSocket() string {
	candidates := []string{
		"/var/lib/mysql/mysql.sock",
		"/var/run/mysqld/mysqld.sock",
		"/tmp/mysql.sock",
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil && !plantedSocket(p) {
			return p
		}
	}
	return "/var/lib/mysql/mysql.sock"
}

// plantedSocket reports whether any local user could have put the socket, or
// a link to one, at path. Whoever answers there receives the root password.
func plantedSocket(path string) bool {
	_, unsafe := socketDirectory(path)
	return unsafe
}

// Resolve one name at a time. Cleaning a path before expanding a directory
// link can make .. select a different parent than connect will use.
func socketDirectory(path string) (shared, unsafe bool) {
	dir := "."
	if filepath.IsAbs(path) {
		dir = "/"
	}
	var parent os.FileInfo
	links := 0
	pending := strings.Split(path, "/")
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		if name == "" || name == "." {
			continue
		}
		next := filepath.Join(dir, name)
		if name == ".." {
			dir, parent = next, nil
			continue
		}
		if parent == nil {
			info, err := os.Lstat(dir)
			if err != nil || !info.IsDir() {
				return shared, true
			}
			parent = info
		}
		entry, err := os.Lstat(next)
		if mode := parent.Mode(); mode.Perm()&0o022 != 0 {
			sticky := mode&os.ModeSticky != 0
			if err != nil || (!sticky && mode.Perm()&0o002 != 0) {
				return true, true
			}
			// A sticky directory protects an existing subdirectory against
			// other writers. A socket or link can disappear on restart.
			if !sticky || !entry.IsDir() || !trustedSocketDir(parent) || !trustedSocketDir(entry) {
				st, ok := entry.Sys().(*syscall.Stat_t)
				if !ok || !databaseSocketOwner(st.Uid) {
					return true, true
				}
				shared = true
			}
		}
		if err != nil {
			// Let connect report a missing socket in a private directory.
			return shared, len(pending) != 0 || !errors.Is(err, os.ErrNotExist)
		}
		if entry.Mode()&os.ModeSymlink == 0 {
			if len(pending) != 0 && !entry.IsDir() {
				return shared, true
			}
			dir, parent = next, entry
			continue
		}
		links++
		if links > 40 { // Linux counts directory and leaf links together.
			return shared, true
		}
		target, err := os.Readlink(next)
		if err != nil {
			return shared, true
		}
		if filepath.IsAbs(target) {
			dir, parent = "/", nil
		}
		pending = append(strings.Split(target, "/"), pending...)
	}
	return shared, false
}

func trustedSocketDir(entry os.FileInfo) bool {
	st, ok := entry.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int64(st.Uid) == int64(os.Geteuid()) || databaseSocketOwner(st.Uid)
}

func databaseSocketOwner(uid uint32) bool {
	if uid == 0 {
		return true
	}
	server, err := user.Lookup("mysql")
	return err == nil && server.Uid == strconv.FormatUint(uint64(uid), 10)
}

var errUntrustedSocket = errors.New("untrusted database socket")

// Check each dial, including reconnects in the administrator pool. A socket
// can change hands after discovery, even in a sticky directory when the
// server removes it on shutdown. Elsewhere the directory decides: a server in
// a container runs as a user this host does not know.
func (c Creds) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "unix" {
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	shared, unsafe := socketDirectory(addr)
	if unsafe {
		return nil, errUntrustedSocket
	}
	var conn net.Conn
	var err error
	if c.admin {
		conn, err = new(net.Dialer).DialContext(ctx, network, addr)
	} else {
		conn, err = dialSocketAsSite(ctx, addr)
	}
	if err != nil {
		return nil, err
	}
	if shared && !trustedSocketPeer(conn) {
		_ = conn.Close()
		return nil, errUntrustedSocket
	}
	return conn, nil
}

// PerAccountQuery opens a short-lived connection with the supplied
// credentials, runs the query, and returns each row as a tab-joined
// string. Empty result set returns (nil, nil). Errors include open,
// query, and scan failures.
//
// Tests can intercept via SetPerAccountQueryForTest.
func PerAccountQuery(ctx context.Context, creds Creds, query string, args ...any) ([]string, error) {
	if fn := getPerAccountQueryMock(); fn != nil {
		return fn(ctx, creds, query, args...)
	}
	var out []string
	err := withAccount(ctx, creds, maxResultBytes, func(ctx context.Context, db *sql.DB) (err error) {
		out, err = runQuery(ctx, db, query, args...)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AdminServerQuery is PerAccountQuery on the server that CSM administers,
// whatever host the login names.
func AdminServerQuery(ctx context.Context, creds Creds, query string, args ...any) ([]string, error) {
	if creds.User == "" {
		return nil, errors.New("the site's configuration has no database user")
	}
	creds.Host, creds.Socket, creds.Port = "", "", 0
	// Tests that stub the query have no server to look up.
	if getPerAccountQueryMock() == nil {
		var err error
		if creds.Host, err = adminServerAddr(); err != nil {
			return nil, err
		}
	}
	return PerAccountQuery(ctx, creds, query, args...)
}

// adminServerAddr is a Creds.Host for the server CSM administers.
func adminServerAddr() (string, error) {
	server, err := loadRootCreds()
	if err != nil {
		return "", err
	}
	network, addr := server.networkAddr()
	if network == "unix" && !strings.HasPrefix(addr, "/") {
		return "", errors.New("the database socket path must be absolute")
	}
	return addr, nil
}

// withAccount runs use on one short-lived connection that delivers at most
// limit bytes.
func withAccount(ctx context.Context, creds Creds, limit int, use func(context.Context, *sql.DB) error) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	ctx, abort := context.WithCancelCause(ctx)
	defer abort(nil)
	cfg := creds.driverConfig()
	cfg.DialFunc = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		raw, err := creds.dial(dialCtx, network, addr)
		if err != nil {
			return nil, err
		}
		return newQueryConn(ctx, raw, limit, abort), nil
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return fmt.Errorf("mysqlclient: open: %w", err)
	}
	db := sql.OpenDB(connector)
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	err = use(ctx, db)
	// The driver can translate a failed socket read into ErrInvalidConn.
	if errors.Is(context.Cause(ctx), ErrResultTooLarge) {
		return ErrResultTooLarge
	}
	return err
}

// The driver grows its buffer on seeing a packet header and reserves all
// columns on seeing a result header. Check both before exposing either.
// Never let the driver read ahead into the next command's reply.
type queryConn struct {
	net.Conn
	readMu       sync.Mutex
	budget       int64
	source       *io.LimitedReader
	buffered     *bufio.Reader
	packetLeft   int
	large        net.Buffers
	continuation bool
	command      atomic.Uint32
	reply        uint32
	abort        context.CancelCauseFunc
}

func newQueryConn(ctx context.Context, raw net.Conn, limit int, abort context.CancelCauseFunc) *queryConn {
	// Close even if the driver has detached its cancellation handler to
	// drain unread rows. Pooled connections outlive their dial context.
	if abort != nil {
		context.AfterFunc(ctx, func() { _ = raw.Close() })
	}
	source := &io.LimitedReader{R: raw, N: int64(limit)}
	return &queryConn{
		Conn: raw, budget: source.N, source: source,
		buffered: bufio.NewReader(source), abort: abort,
	}
}

func (c *queryConn) Read(p []byte) (int, error) {
	// net.Conn permits concurrent reads. Reserve and charge each read
	// together, without blocking cancellation or writes.
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if c.packetLeft == 0 {
		if err := c.startPacket(); err != nil {
			if err == ErrResultTooLarge && c.abort != nil {
				c.abort(err)
			}
			return 0, err
		}
	}
	p = p[:min(len(p), c.packetLeft)]
	if len(c.large) != 0 {
		n, _ := c.large.Read(p) // EOF here ends the packet, not the connection.
		c.packetLeft -= n
		return n, nil
	}
	n, err := c.buffered.Read(p)
	c.packetLeft -= n
	return n, err
}

const (
	packetHeaderSize = 4
	maxPacketBody    = 1<<24 - 1
	comStmtPrepare   = 0x16
)

const (
	resultReply = iota + 1
	prepareReply
)

func (c *queryConn) startPacket() error {
	if command := c.command.Swap(0); command != 0 {
		c.reply = command
		if c.abort == nil {
			// A pooled connection gets a fresh budget per command. Charge
			// any bytes the server sent before the command as well.
			c.source.N = c.budget - int64(c.buffered.Buffered())
		}
	}
	header, err := c.buffered.Peek(packetHeaderSize)
	if err != nil {
		if c.source.N == 0 {
			return ErrResultTooLarge
		}
		if err == io.EOF && len(header) > 0 {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	size := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	total := packetHeaderSize + size
	if int64(total) > c.source.N+int64(c.buffered.Buffered()) {
		return ErrResultTooLarge
	}
	if !c.continuation && c.reply != 0 && size > 0 {
		// A count takes up to nine bytes.
		start, err := c.buffered.Peek(packetHeaderSize + min(size, 9))
		if err == io.EOF {
			return io.ErrUnexpectedEOF
		}
		if err != nil {
			return err
		}
		columns, final := replyColumns(start[packetHeaderSize:], c.reply == prepareReply)
		if columns > maxColumns {
			return ErrResultTooLarge
		}
		if final {
			c.reply = 0
		}
	}
	if err := c.bufferPacket(total); err != nil {
		return err
	}
	c.continuation = size == maxPacketBody
	c.packetLeft = total
	return nil
}

// Keep small packets in the read-ahead buffer. For larger ones, grow only
// as data arrives, one chunk at a time, never by the advertised length.
func (c *queryConn) bufferPacket(total int) error {
	var chunks net.Buffers
	for total > 0 {
		chunk, err := c.buffered.Peek(min(total, c.buffered.Size()))
		if err == io.EOF {
			return io.ErrUnexpectedEOF
		}
		if err != nil {
			return err
		}
		if len(chunks) == 0 && len(chunk) == total {
			return nil
		}
		chunks = append(chunks, bytes.Clone(chunk))
		_, _ = c.buffered.Discard(len(chunk))
		total -= len(chunk)
	}
	c.large = chunks
	return nil
}

// replyColumns reads the column count at the start of a reply. Without any
// columns, as after an OK, another reply can follow.
func replyColumns(body []byte, preparing bool) (columns uint64, final bool) {
	if preparing && body[0] == 0 {
		// The count follows the statement number. The driver refuses a
		// reply without it.
		if len(body) < 7 {
			return 0, true
		}
		return uint64(binary.LittleEndian.Uint16(body[5:])), true
	}
	width := 0
	switch body[0] {
	case 0xfb: // a request for a local file, which is refused
		return 0, false
	case 0xff: // an error
		return 0, true
	case 0xfc:
		width = 2
	case 0xfd:
		width = 3
	case 0xfe:
		width = 8
	default:
		return uint64(body[0]), body[0] != 0
	}
	var count [8]byte
	copy(count[:width], body[1:])
	columns = binary.LittleEndian.Uint64(count[:])
	return columns, columns != 0
}

// Write notes the start of a command, whose first packet has number zero. The
// login continues the numbers of the server.
func (c *queryConn) Write(p []byte) (int, error) {
	if len(p) > packetHeaderSize && p[3] == 0 {
		if p[packetHeaderSize] == comStmtPrepare {
			c.command.Store(prepareReply)
		} else {
			c.command.Store(resultReply)
		}
	}
	return c.Conn.Write(p)
}

// PerAccountExec returns the number of rows changed using the same account
// and schema as PerAccountQuery.
func PerAccountExec(ctx context.Context, creds Creds, stmt string, args ...any) (int64, error) {
	var changed int64
	err := withAccount(ctx, creds, maxResultBytes, func(ctx context.Context, db *sql.DB) error {
		res, err := db.ExecContext(ctx, stmt, args...)
		if err != nil {
			return err
		}
		changed, err = res.RowsAffected()
		return err
	})
	return changed, err
}

// PerAccountQueryFunc is the signature SetPerAccountQueryForTest accepts.
type PerAccountQueryFunc func(ctx context.Context, creds Creds, query string, args ...any) ([]string, error)

var (
	perAccountMockMu sync.RWMutex
	perAccountMock   PerAccountQueryFunc
)

// SetPerAccountQueryForTest installs an interceptor for
// PerAccountQuery. Pass nil to clear and restore the real database/sql
// path. Production code paths must NOT call this.
func SetPerAccountQueryForTest(fn PerAccountQueryFunc) {
	perAccountMockMu.Lock()
	defer perAccountMockMu.Unlock()
	perAccountMock = fn
}

func getPerAccountQueryMock() PerAccountQueryFunc {
	perAccountMockMu.RLock()
	defer perAccountMockMu.RUnlock()
	return perAccountMock
}

// runQuery is the shared execution path for any *sql.DB. Internal so
// the package can grow a RootDB-backed singleton later without
// duplicating the row-iteration code.
func runQuery(ctx context.Context, db *sql.DB, query string, args ...any) ([]string, error) {
	cctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	rows, err := db.QueryContext(cctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("mysqlclient: query: %w", err)
	}
	out, err := collectRows(rows, maxResultBytes)
	// Close drains any later results and can be the first read to fail.
	if closeErr := rows.Close(); err == nil && closeErr != nil {
		return nil, fmt.Errorf("mysqlclient: drain: %w", closeErr)
	}
	return out, err
}

// maxResultBytes bounds one result. An account chooses the server its site
// uses, and that server can ignore every LIMIT.
const maxResultBytes = 256 << 20

// maxColumns is the most that MySQL and MariaDB allow in one result.
const maxColumns = 4096

// ErrResultTooLarge means the query could not be checked in full.
var ErrResultTooLarge = errors.New("mysqlclient: result is too large")

// collectRows formats rows as `mysql -N -B` prints them.
func collectRows(rows *sql.Rows, limit int) ([]string, error) {
	const rowOverhead = 64
	cols, err := rows.Columns()
	if err != nil {
		return nil, fmt.Errorf("mysqlclient: columns: %w", err)
	}
	out := make([]string, 0)
	raw := make([]sql.NullString, len(cols))
	scanArgs := make([]any, len(cols))
	for i := range raw {
		scanArgs[i] = &raw[i]
	}
	for rows.Next() {
		if err = rows.Scan(scanArgs...); err != nil {
			return nil, fmt.Errorf("mysqlclient: scan: %w", err)
		}
		// Reserve space for the row and its separators before escaping
		// any fields. A single field can exceed the remaining budget.
		limit -= rowOverhead + max(0, len(cols)-1)
		if limit < 0 {
			return nil, ErrResultTooLarge
		}
		parts := make([]string, len(cols))
		for i, v := range raw {
			if v.Valid {
				parts[i], err = mysqlBatchEscape(v.String, limit)
				if err != nil {
					return nil, err
				}
			} else {
				parts[i] = "NULL"
			}
			limit -= len(parts[i])
			if limit < 0 {
				return nil, ErrResultTooLarge
			}
		}
		out = append(out, strings.Join(parts, "\t"))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysqlclient: iterate: %w", err)
	}
	return out, nil
}

var batchEscapes = [256]byte{0: '0', '\n': 'n', '\r': 'r', '\t': 't', '\\': '\\'}

func mysqlBatchEscape(s string, limit int) (string, error) {
	size := len(s)
	if size > limit {
		return "", ErrResultTooLarge
	}
	for i := 0; i < len(s); i++ {
		if batchEscapes[s[i]] != 0 {
			size++
			if size > limit {
				return "", ErrResultTooLarge
			}
		}
	}
	if size == len(s) {
		return s, nil
	}
	var b strings.Builder
	b.Grow(size)
	for i := 0; i < len(s); i++ {
		if escaped := batchEscapes[s[i]]; escaped != 0 {
			b.WriteByte('\\')
			b.WriteByte(escaped)
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String(), nil
}

// BatchUnescape is the exact inverse of mysqlBatchEscape (and of `mysql -N -B`
// batch-mode output): it turns the escaped sequences \0 \n \r \t \\ back into
// their raw bytes. Because the escaper backslash-escapes every literal
// backslash, a backslash in batch output is always the start of one of these
// sequences, so the inverse is unambiguous and round-trips byte-for-byte.
//
// Callers that write a value read from batch output back to the database must
// unescape first; otherwise a real newline persists as the two-byte literal
// "\n", corrupting the value and breaking PHP-serialized length prefixes.
func BatchUnescape(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case '0':
			b.WriteByte(0)
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '\\':
			b.WriteByte('\\')
		default:
			// Not a batch-escape sequence: keep both bytes verbatim.
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// --- Root creds via /root/.my.cnf ---------------------------------------

var (
	rootMu   sync.Mutex
	rootDB   *sql.DB
	rootPath = "/root/.my.cnf"
)

// SetRootCnfPath overrides the [client] config path before the first
// RootDB() call. Tests set this to a tempdir-rooted .my.cnf.
func SetRootCnfPath(p string) {
	rootMu.Lock()
	defer rootMu.Unlock()
	rootPath = p
	// Drop any cached DB so the next RootDB() rebuilds from the new path.
	if rootDB != nil {
		_ = rootDB.Close()
		rootDB = nil
	}
}

// RootQuery runs a query as root using the credentials in
// /root/.my.cnf (or the path set via SetRootCnfPath). It mirrors the
// historical `mysql -N -B -e <query>` invocation that picked up
// /root/.my.cnf implicitly. The connection is pooled across calls.
//
// Tests can intercept via SetRootQueryForTest.
func RootQuery(ctx context.Context, query string, args ...any) ([]string, error) {
	if fn := getRootQueryMock(); fn != nil {
		return fn(ctx, "", query, args...)
	}
	db, err := RootDB()
	if err != nil {
		return nil, err
	}
	return runQuery(ctx, db, query, args...)
}

// RootSchema runs administrator statements on one database. When access
// depends on a site login, CheckedServer holds the address returned by
// CheckLoginPrivileges.
type RootSchema struct {
	Name          string
	CheckedServer string
}

func (s RootSchema) credentials() (Creds, error) {
	creds, err := loadRootCreds()
	if err != nil {
		return Creds{}, err
	}
	if s.CheckedServer != "" {
		_, addr := creds.networkAddr()
		if addr != s.CheckedServer {
			return Creds{}, errors.New("database server changed since the ownership check")
		}
		// Pin even an automatically selected socket. The default socket
		// lookup depends on which files exist at the moment of the call.
		creds.Host, creds.Socket, creds.Port = addr, "", 0
	}
	creds.DBName = s.Name
	return creds, nil
}

// Exec runs a non-SELECT statement as administrator.
func (s RootSchema) Exec(ctx context.Context, stmt string, args ...any) (int64, error) {
	if fn := getRootExecMock(); fn != nil {
		return fn(ctx, s.Name, stmt, args...)
	}
	creds, err := s.credentials()
	if err != nil {
		return 0, err
	}
	changed, err := PerAccountExec(ctx, creds, stmt, args...)
	if err != nil {
		return 0, fmt.Errorf("mysqlclient: exec %s: %w", s.Name, err)
	}
	return changed, nil
}

// ExecSession runs stmts in order as administrator on one connection, so a SET
// SESSION applies to those after it. It stops at the first error.
func (s RootSchema) ExecSession(ctx context.Context, stmts ...string) error {
	if fn := getRootExecMock(); fn != nil {
		for _, stmt := range stmts {
			if _, err := fn(ctx, s.Name, stmt); err != nil {
				return err
			}
		}
		return nil
	}
	creds, err := s.credentials()
	if err != nil {
		return err
	}
	err = withAccount(ctx, creds, maxResultBytes, func(ctx context.Context, db *sql.DB) error {
		conn, connErr := db.Conn(ctx)
		if connErr != nil {
			return connErr
		}
		defer func() { _ = conn.Close() }()
		for _, stmt := range stmts {
			if _, execErr := conn.ExecContext(ctx, stmt); execErr != nil {
				return execErr
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("mysqlclient: exec %s: %w", s.Name, err)
	}
	return nil
}

// RootQueryFunc is the signature SetRootQueryForTest accepts. schema is
// empty for RootQuery, non-empty for RootQuerySchema.
type RootQueryFunc func(ctx context.Context, schema, query string, args ...any) ([]string, error)

// RootExecFunc is the signature SetRootExecForTest accepts.
type RootExecFunc func(ctx context.Context, schema, stmt string, args ...any) (int64, error)

var (
	rootQueryMockMu sync.RWMutex
	rootQueryMock   RootQueryFunc
	rootExecMockMu  sync.RWMutex
	rootExecMock    RootExecFunc
)

// SetRootQueryForTest installs an interceptor for RootQuery /
// RootQuerySchema. Pass nil to clear and restore the real database/sql
// path. Production code paths must NOT call this.
func SetRootQueryForTest(fn RootQueryFunc) {
	rootQueryMockMu.Lock()
	defer rootQueryMockMu.Unlock()
	rootQueryMock = fn
}

// SetRootExecForTest installs an interceptor for RootSchema.Exec and
// ExecSession. Pass nil to clear and restore the real database/sql path. Production code paths
// must NOT call this.
func SetRootExecForTest(fn RootExecFunc) {
	rootExecMockMu.Lock()
	defer rootExecMockMu.Unlock()
	rootExecMock = fn
}

func getRootQueryMock() RootQueryFunc {
	rootQueryMockMu.RLock()
	defer rootQueryMockMu.RUnlock()
	return rootQueryMock
}

func getRootExecMock() RootExecFunc {
	rootExecMockMu.RLock()
	defer rootExecMockMu.RUnlock()
	return rootExecMock
}

// RootDB returns the pooled root MySQL handle backed by /root/.my.cnf
// when present (or the path set via SetRootCnfPath), falling back to
// the mysql CLI's root socket-auth default. sql.Open does not contact
// the server until the first query.
func RootDB() (*sql.DB, error) {
	return rootSingleton()
}

// RootQuerySchema runs a query against an explicit schema using root
// creds. Mirrors `mysql <schema> -e <query>`.
func RootQuerySchema(ctx context.Context, schema, query string, args ...any) ([]string, error) {
	return RootSchema{Name: schema}.Query(ctx, query, args...)
}

// Query reads rows as administrator.
func (s RootSchema) Query(ctx context.Context, query string, args ...any) ([]string, error) {
	if fn := getRootQueryMock(); fn != nil {
		return fn(ctx, s.Name, query, args...)
	}
	creds, err := s.credentials()
	if err != nil {
		return nil, err
	}
	return PerAccountQuery(ctx, creds, query, args...)
}

// Preserve the driver's idle socket check. Unexpected data may already
// have reached our read-ahead buffer instead of waiting in the socket.
type pooledQueryConn struct{ *queryConn }

func (c Creds) dialPooled(ctx context.Context, network, addr string) (net.Conn, error) {
	raw, err := c.dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return pooledQueryConn{newQueryConn(ctx, raw, maxResultBytes, nil)}, nil
}

func (c pooledQueryConn) SyscallConn() (syscall.RawConn, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.packetLeft != 0 || c.buffered.Buffered() != 0 {
		return nil, errors.New("mysqlclient: unexpected data on idle connection")
	}
	return c.Conn.(syscall.Conn).SyscallConn()
}

func rootSingleton() (*sql.DB, error) {
	rootMu.Lock()
	defer rootMu.Unlock()
	if rootDB == nil {
		rootDB = sql.OpenDB(rootConnector{})
		// Conservative pool: root scans run at most a few queries per
		// minute, sharing one idle connection is plenty.
		rootDB.SetMaxOpenConns(2)
		rootDB.SetMaxIdleConns(1)
		rootDB.SetConnMaxLifetime(5 * time.Minute)
	}
	return rootDB, nil
}

// rootConnector reads the credentials for each new connection, so the pool
// follows a password rotation without a restart.
type rootConnector struct{}

func (rootConnector) Connect(ctx context.Context) (driver.Conn, error) {
	creds, err := loadRootCreds()
	if err != nil {
		return nil, err
	}
	connector, err := mysql.NewConnector(creds.driverConfig())
	if err != nil {
		return nil, fmt.Errorf("mysqlclient: root open: %w", err)
	}
	return connector.Connect(ctx)
}

func (rootConnector) Driver() driver.Driver { return mysql.MySQLDriver{} }

// loadRootCreds parses /root/.my.cnf's [client] section (or the
// path set via SetRootCnfPath) when the file exists. The format is the
// same INI subset mysql_config_editor / the official client honour:
// section header in `[client]`, key=value pairs (values may be
// unquoted, single quoted, or double quoted; matching quote is
// stripped).
//
// Missing files and omitted user keys fall back to user=root with an
// empty password so Unix socket-auth setups keep matching `mysql -e`.
func loadRootCreds() (Creds, error) {
	rootMu.Lock()
	path := rootPath
	rootMu.Unlock()

	creds := Creds{User: "root", admin: true}

	// #nosec G304 -- path is operator-configured at init time, not
	// attacker-controlled.
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return creds, nil
		}
		return Creds{}, fmt.Errorf("mysqlclient: open %s: %w", path, err)
	}
	defer f.Close()

	inClient := false
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 4096), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inClient = strings.EqualFold(line, "[client]") || strings.EqualFold(line, "[mysql]")
			continue
		}
		if !inClient {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = unquote(strings.TrimSpace(val))
		switch strings.ToLower(key) {
		case "user":
			if val != "" {
				creds.User = val
			}
		case "password", "pass":
			creds.Password = val
		case "host":
			creds.Host = val
		case "port":
			if p, perr := strconv.Atoi(val); perr == nil {
				creds.Port = p
			}
		case "socket":
			creds.Socket = val
		}
	}
	if err := scanner.Err(); err != nil {
		return Creds{}, fmt.Errorf("mysqlclient: read %s: %w", path, err)
	}
	return creds, nil
}

func unquote(s string) string {
	if len(s) >= 2 {
		first, last := s[0], s[len(s)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}
