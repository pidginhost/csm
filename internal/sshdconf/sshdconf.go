// Package sshdconf reads the effective sshd_config the way sshd itself does:
// Include directives are followed, Match blocks are ignored because their
// directives are connection-scoped, and most keywords keep first-match-wins
// semantics.
//
// Port is the exception. sshd accumulates every Port directive, so a config
// can name several listening ports; collapsing them into a single value hides
// ports and makes any firewall guard built on top of it wrong.
package sshdconf

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// DefaultPath is where sshd reads its configuration from.
const DefaultPath = "/etc/ssh/sshd_config"

// defaultPort is OpenSSH's compiled-in listen port, used when nothing in the
// config names one.
const defaultPort = 22

// maxIncludeDepth mirrors OpenSSH's own nesting limit. Without it a config
// that includes itself recurses until the stack overflows, which Go cannot
// recover from.
const maxIncludeDepth = 16

// maxLineBytes caps how much of one line is kept. No real directive comes
// close; the cap exists so a corrupt file cannot be read into the daemon's
// memory whole. The remainder of an over-long line is discarded and parsing
// continues with the next one.
const maxLineBytes = 64 * 1024

// compiledDefaults are the OpenSSH defaults for the keywords CSM reads.
var compiledDefaults = map[string]string{
	"addressfamily":          "any",
	"protocol":               "2",
	"passwordauthentication": "yes",
	"permitrootlogin":        "prohibit-password",
	"maxauthtries":           "6",
	"x11forwarding":          "no",
	"usedns":                 "no",
}

// FS is the file access parsing needs. It matches the corresponding subset of
// the internal/checks OS injector, so that package can pass its own hook and
// keep its tests fake-driven.
type FS interface {
	Open(name string) (*os.File, error)
	Glob(pattern string) ([]string, error)
}

// OSFS reads the real filesystem.
type OSFS struct{}

// #nosec G304 -- callers pass the operator-owned sshd config path.
func (OSFS) Open(name string) (*os.File, error) { return os.Open(name) }

// Glob expands an Include pattern.
func (OSFS) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }

// Config is a parsed sshd_config.
type Config struct {
	present bool
	partial bool
	values  map[string]string
	files   []string
	digests [][sha256.Size]byte

	ports           []int
	listenAddresses []listenAddress

	readErr error
}

type listenAddress struct {
	host string
	port int
}

// Parse reads path and every file it includes. Present reports whether the
// root file was readable. Partial also accounts for incomplete Includes.
func Parse(fsys FS, path string) *Config {
	c := &Config{values: make(map[string]string)}
	c.present = c.parseFile(fsys, path, filepath.Dir(path), 0, make(map[string]struct{}), false)
	return c
}

// Present reports whether the root config file was readable.
func (c *Config) Present() bool { return c.present }

// Partial reports whether something sshd would read was not read in full, so
// the parsed values may not be the effective ones.
func (c *Config) Partial() bool { return c.partial || c.readErr != nil }

// ReadError reports the first file that is there but could not be read, or the
// first Include that could not be listed. The settings and the digest then
// describe only a part of what sshd reads. Unlike Partial, it leaves out a line
// too long to keep and an Include nested too deep: every byte that was read is
// in the digest, so a change is still seen.
func (c *Config) ReadError() error { return c.readErr }

// An Include can match a directory. The main config must be a file.
func (c *Config) noteReadError(err error, included bool) {
	if c.readErr == nil && err != nil && !errors.Is(err, os.ErrNotExist) && !(included && errors.Is(err, syscall.EISDIR)) {
		c.readErr = err
	}
}

// Files lists every file the parse read, root first then Includes in the
// order sshd would read them. Change detection has to cover all of them:
// a drop-in can flip a setting without touching the root file.
func (c *Config) Files() []string {
	return append([]string(nil), c.files...)
}

// FileDigests maps every file the parse read to the SHA-256 of its content.
func (c *Config) FileDigests() map[string]string {
	digests := make(map[string]string, len(c.files))
	for i, file := range c.files {
		digests[file] = hex.EncodeToString(c.digests[i][:])
	}
	return digests
}

// Digest identifies the file paths and exact bytes consumed by Parse, in
// read order. Hashing through the parser keeps the effective values and the
// change-detection digest on one coherent filesystem snapshot.
func (c *Config) Digest() string {
	h := sha256.New()
	for i, file := range c.files {
		h.Write([]byte(file))
		h.Write([]byte{0})
		h.Write(c.digests[i][:])
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Value returns the effective value of keyword, lowercased, falling back to
// the OpenSSH compiled default. Keywords with no shipped default return "".
func (c *Config) Value(keyword string) string {
	key := strings.ToLower(keyword)
	if v, ok := c.values[key]; ok {
		return strings.ToLower(v)
	}
	return compiledDefaults[key]
}

// ListenPorts returns the sorted TCP ports sshd accepts connections on.
//
// Port applies only to ListenAddress entries that omit a port, so a config
// where every ListenAddress carries its own port never binds the Port value.
func (c *Config) ListenPorts() []int {
	v4, v6 := c.listenPorts(false)
	return sortedUnique(append(v4, v6...))
}

// RemoteListenPorts returns the IPv4 and IPv6 ports reachable beyond the
// local host. It honors AddressFamily and explicit ListenAddress directives,
// and excludes loopback-only listeners that an inbound firewall cannot cut
// off.
func (c *Config) RemoteListenPorts() (ipv4, ipv6 []int) {
	return c.listenPorts(true)
}

// parseFile reads one config file, following Include directives relative to
// rootDir. It reports whether the file was readable.
func (c *Config) parseFile(fsys FS, path, rootDir string, depth int, seen map[string]struct{}, collectOnly bool) bool {
	if depth > maxIncludeDepth {
		c.partial = true
		return false
	}
	path = filepath.Clean(path)
	// A glob may match its containing file, and mutually recursive globs can
	// branch exponentially before the depth limit. Re-reading a file cannot
	// change this parser's first-value or set-like accumulated results.
	if _, parsed := seen[path]; parsed {
		return false
	}
	seen[path] = struct{}{}

	f, err := fsys.Open(path)
	if err != nil {
		c.noteReadError(err, depth > 0)
		return false
	}
	defer func() { _ = f.Close() }()
	c.files = append(c.files, path)
	c.digests = append(c.digests, [sha256.Size]byte{})
	digestIndex := len(c.digests) - 1
	contentHash := sha256.New()
	defer func() { copy(c.digests[digestIndex][:], contentHash.Sum(nil)) }()

	inMatch := false
	reader := bufio.NewReader(io.TeeReader(f, contentHash))
	for {
		rawLine, more, err := readLine(reader)
		truncated := errors.Is(err, bufio.ErrTooLong)
		if truncated {
			c.partial = true
		} else if err != nil {
			c.noteReadError(err, depth > 0)
			return false
		}
		if !more {
			break
		}
		line := strings.TrimSpace(rawLine)
		if truncated {
			// A trailing separator proves the last argument was complete.
			line = strings.TrimLeft(rawLine, " \t")
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		keyword, args, ok := splitDirective(line, truncated)
		if !ok {
			continue
		}

		// A Match block runs to EOF in the effective global view. Its
		// directives do not apply globally, but Include targets are still read
		// by sshd and must be recorded for change detection.
		if keyword == "match" {
			inMatch = true
			continue
		}
		if keyword == "include" {
			// sshd resolves a relative Include against its config directory,
			// not against the including file, so nested drop-ins agree with
			// the top-level file.
			for _, pattern := range args {
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(rootDir, pattern)
				}
				matches, globErr := fsys.Glob(pattern)
				c.noteReadError(globErr, true)
				for _, m := range matches {
					c.parseFile(fsys, m, rootDir, depth+1, seen, collectOnly || inMatch)
				}
			}
			continue
		}
		if inMatch || collectOnly {
			continue
		}

		switch keyword {
		case "port":
			if port, valid := parsePort(args[0]); valid {
				c.ports = append(c.ports, port)
			}
		case "listenaddress":
			c.recordListenAddress(args[0])
		default:
			if _, exists := c.values[keyword]; !exists {
				c.values[keyword] = args[0]
			}
		}
	}
	return true
}

// readLine returns the next line without its terminator, keeping at most
// maxLineBytes of it. ReadLine hides a read error after a partial line.
// ReadSlice preserves that error and bounds the discarded tail.
func readLine(r *bufio.Reader) (string, bool, error) {
	var line strings.Builder
	for {
		chunk, err := r.ReadSlice('\n')
		if err == nil {
			chunk = chunk[:len(chunk)-1]
		} else if err != bufio.ErrBufferFull && err != io.EOF {
			return "", false, err
		}
		// Allow for a CR and one byte that proves the line was too long.
		remaining := maxLineBytes + 2 - line.Len()
		line.Write(chunk[:min(remaining, len(chunk))])
		if err == bufio.ErrBufferFull {
			continue
		}
		raw := line.String()
		if err == nil {
			raw = strings.TrimSuffix(raw, "\r")
		}
		if len(raw) > maxLineBytes {
			return raw[:maxLineBytes], true, bufio.ErrTooLong
		}
		return raw, err == nil || len(raw) > 0, nil
	}
}

// recordListenAddress records an address and its optional explicit port.
// Forms without a port inherit every Port directive.
func (c *Config) recordListenAddress(value string) {
	host, portStr, err := net.SplitHostPort(value)
	if err != nil {
		c.listenAddresses = append(c.listenAddresses, listenAddress{host: strings.Trim(value, "[]")})
		return
	}
	port, valid := parsePort(portStr)
	if !valid {
		c.listenAddresses = append(c.listenAddresses, listenAddress{host: host})
		return
	}
	c.listenAddresses = append(c.listenAddresses, listenAddress{host: host, port: port})
}

// splitDirective splits a keyword from its OpenSSH-style argument vector.
// Quoting, basic escapes, and comments follow argv_split in OpenSSH.
func splitDirective(line string, truncated bool) (keyword string, args []string, ok bool) {
	sep := strings.IndexFunc(line, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '='
	})
	if sep <= 0 {
		return "", nil, false
	}
	keyword = strings.ToLower(line[:sep])
	rest := strings.TrimLeft(line[sep:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	args, ok = splitArguments(rest, truncated)
	if !ok || len(args) == 0 {
		return "", nil, false
	}
	return keyword, args, true
}

func splitArguments(s string, truncated bool) ([]string, bool) {
	var args []string
	for i := 0; i < len(s); {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i == len(s) || s[i] == '#' {
			break
		}

		var arg strings.Builder
		var quote byte
		for i < len(s) {
			ch := s[i]
			switch {
			case ch == '\\' && i+1 < len(s) &&
				(s[i+1] == '\'' || s[i+1] == '"' || s[i+1] == '\\' || (quote == 0 && s[i+1] == ' ')):
				i++
				arg.WriteByte(s[i])
			case quote == 0 && (ch == ' ' || ch == '\t'):
				i++
				goto argumentDone
			case quote == 0 && (ch == '\'' || ch == '"'):
				quote = ch
			case quote != 0 && ch == quote:
				quote = 0
			default:
				arg.WriteByte(ch)
			}
			i++
		}

		// An unfinished Include argument may name a different file or
		// turn a valid pattern into a listing error. Keep complete words.
		if truncated {
			break
		}
	argumentDone:
		if quote != 0 {
			return nil, false
		}
		args = append(args, arg.String())
	}
	return args, true
}

func parsePort(s string) (int, bool) {
	port, err := strconv.Atoi(strings.TrimSpace(s))
	if err == nil {
		return port, port >= 1 && port <= 65535
	}
	port, err = net.LookupPort("tcp", s)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func (c *Config) listenPorts(remoteOnly bool) (ipv4, ipv6 []int) {
	base := c.ports
	if len(base) == 0 {
		base = []int{defaultPort}
	}
	allowV4 := c.Value("addressfamily") != "inet6"
	allowV6 := c.Value("addressfamily") != "inet"

	if len(c.listenAddresses) == 0 {
		if allowV4 {
			ipv4 = append(ipv4, base...)
		}
		if allowV6 {
			ipv6 = append(ipv6, base...)
		}
		return sortedUnique(ipv4), sortedUnique(ipv6)
	}

	for _, listener := range c.listenAddresses {
		isV4, isV6, loopback := addressFamilies(listener.host)
		if remoteOnly && loopback {
			continue
		}
		ports := base
		if listener.port != 0 {
			ports = []int{listener.port}
		}
		if allowV4 && isV4 {
			ipv4 = append(ipv4, ports...)
		}
		if allowV6 && isV6 {
			ipv6 = append(ipv6, ports...)
		}
	}
	return sortedUnique(ipv4), sortedUnique(ipv6)
}

func addressFamilies(host string) (ipv4, ipv6, loopback bool) {
	if host == "*" {
		return true, true, false
	}
	canonicalHost := strings.TrimSuffix(strings.ToLower(host), ".")
	if canonicalHost == "localhost" || strings.HasSuffix(canonicalHost, ".localhost") {
		return true, true, true
	}
	if zone := strings.LastIndex(host, "%"); zone >= 0 {
		host = host[:zone]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return true, true, false
	}
	if ip.To4() != nil {
		return true, false, ip.IsLoopback()
	}
	return false, true, ip.IsLoopback()
}

func sortedUnique(ports []int) []int {
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}
