package challenge

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/atomicio"
)

// DefaultMapPath is the webserver-readable Apache / LSWS RewriteMap.
// It lives in the service's cache directory rather than state_path
// (mode 0700, private to CSM's bbolt database) or the runtime directory:
// Apache and LSWS validate a txt: RewriteMap at config-parse time and Nginx
// fails on a missing include, so the maps are part of the webserver's
// configuration and must exist while CSM is stopped -- package upgrades,
// restores, reboots. systemd deletes the runtime directory on every stop
// and keeps the cache directory.
const DefaultMapPath = "/var/cache/csm/challenge_ips.txt"

// DefaultNginxMapPath is the webserver-readable Nginx map include.
const DefaultNginxMapPath = "/var/cache/csm/challenge_ips.nginx.map"

// challengeEntry stores the challenge metadata for a single IP.
type challengeEntry struct {
	FindingID string
	// Check routed the address here; a timeout block names it when there
	// is no root.
	Check         string
	ExpiresAt     time.Time
	Reason        string
	NonEscalating bool
	// Central marks a challenge resting on central intelligence alone.
	Central bool
	// Root is the admission evidence the challenge answered; the zero
	// value when it had none. RootErr is the refusal that left it none.
	Root    admission.Evidence
	RootErr error
}

// ExpiredEntry is returned by ExpiredEntries for escalation. Root is the
// admission evidence its challenge answered, for the timeout to answer
// again; RootErr is the refusal that left it without one.
type ExpiredEntry struct {
	FindingID string
	Check     string
	IP        string
	Reason    string
	Root      admission.Evidence
	RootErr   error
}

// PassStore keeps challenge passes across restarts.
type PassStore interface {
	PutChallengePass(ip string, at time.Time) error
	// ChallengePasses returns passes after cutoff and deletes older ones.
	ChallengePasses(cutoff time.Time) (map[string]time.Time, error)
}

const (
	// passEscalationGrace is how long a pass spares an address the timeout
	// block. The bypass cookie waves a returning browser through for as long,
	// so a timeout inside it means the visitor left, not that it failed.
	passEscalationGrace = verifyCookieTTL
	// PassMemory is how long a pass is remembered. Login, XML-RPC and
	// enumeration counts read each site's last log lines, which on a quiet
	// site can be days old; an address's lines from before its pass stop
	// counting while the pass is remembered. Those counters must also
	// discard older lines so forgetting a pass cannot revive its evidence.
	PassMemory = 7 * 24 * time.Hour
)

// IPList manages the set of IPs that should see challenge pages.
// Webserver integrations read its maps to redirect IPs to the challenge server.
type IPList struct {
	path        string
	nginxPath   string
	nginxReload func() error
	// mapErr is why the last map write failed; maintenance retries until nil.
	mapErr error
	// nginxReloadOwed marks a failed Nginx map write: the file may have
	// changed anyway, so the retry reloads even when it finds it current.
	nginxReloadOwed bool
	// nginxReloadErr is why the last Nginx reload failed; maintenance retries
	// until nil.
	nginxReloadErr error
	// reloadsStarted numbers the reloads, which can overlap; reloadSettled is
	// the newest one whose outcome is known.
	reloadsStarted, reloadSettled uint64
	ips                           map[string]challengeEntry
	// passes holds when each address last passed a challenge.
	passes        map[string]time.Time
	passStore     PassStore
	lastPassPrune time.Time
	mu            sync.Mutex
	gate          PortGate
	// Take gateMu before mu. It orders all membership changes, map writes
	// and port gate updates without making lookups wait for disk or netlink.
	gateMu sync.Mutex
}

// NewIPList creates an IP list writer for the webserver-facing map at
// mapPath and clears any entries a previous run left in it.
func NewIPList(mapPath string) *IPList {
	l := &IPList{
		path:   mapPath,
		ips:    make(map[string]challengeEntry),
		passes: make(map[string]time.Time),
	}
	_ = l.flush()
	return l
}

// SetPassStore persists future passes to ps and restores the ones it still
// remembers. On a read error the earlier passes stay unknown; the list and
// future passes still work.
func (l *IPList) SetPassStore(ps PassStore) error {
	cutoff := time.Now().Add(-PassMemory)
	known, err := ps.ChallengePasses(cutoff)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.passStore = ps
	for ip, at := range known {
		ip = canonicalIP(ip)
		if at.After(cutoff) && at.After(l.passes[ip]) {
			l.passes[ip] = at
		}
	}
	return err
}

// Passes returns remembered passes and their retention cutoff together,
// so a scan cannot retain evidence longer than this snapshot retains passes.
func (l *IPList) Passes() (map[string]time.Time, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := time.Now().Add(-PassMemory)
	out := make(map[string]time.Time, len(l.passes))
	for ip, at := range l.passes {
		if at.After(cutoff) {
			out[ip] = at
		}
	}
	return out, cutoff
}

// SetPortGate attaches a PortGate so every Add/Remove also opens or
// closes the kernel-level allow. Nil is a no-op (callers don't have to
// branch on whether the gate is configured). Safe to call before any
// Add/Remove; not safe to swap a non-nil gate for another at runtime.
func (l *IPList) SetPortGate(g PortGate) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gate = g
}

// SetNginxMap attaches a second map writer for Nginx stacks. The
// callback runs only when the rendered include content changes.
func (l *IPList) SetNginxMap(path string, reload func() error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultNginxMapPath
	}
	l.gateMu.Lock()
	l.nginxPath = path
	l.nginxReload = reload
	changed := l.flush()
	l.gateMu.Unlock()
	l.reloadNginx(changed, reload)
}

// Add marks an IP for challenge with the given reason.
func (l *IPList) Add(ip string, reason string, duration time.Duration) {
	l.put(ip, challengeEntry{Reason: reason}, duration, true)
}

// AddNonEscalating marks an IP for challenge without timeout-to-block escalation.
func (l *IPList) AddNonEscalating(ip string, reason string, duration time.Duration) {
	l.put(ip, challengeEntry{Reason: reason, NonEscalating: true}, duration, true)
}

// AddWithFindingID preserves the originating audit identity for timeout
// escalation. It does not change challenge duration or escalation policy.
func (l *IPList) AddWithFindingID(ip, reason string, duration time.Duration, findingID string) {
	l.put(ip, challengeEntry{Reason: reason, FindingID: findingID}, duration, true)
}

// AddWithRoot also keeps the check that routed the address and the
// admission evidence the challenge answered, so a timeout escalation answers
// the same observation again rather than a new one. root may be zero, with
// rootErr the refusal that left it so.
func (l *IPList) AddWithRoot(ip, reason string, duration time.Duration, findingID, check string, root admission.Evidence, rootErr error) {
	l.put(ip, challengeEntry{Reason: reason, FindingID: findingID, Check: check, Root: root, RootErr: rootErr}, duration, true)
}

// RouteLocal installs a local challenge unless another local route already
// owns the address and its timeout. A listing that would expire without a
// block yields to one that escalates.
func (l *IPList) RouteLocal(ip, reason string, duration time.Duration, findingID, check string, root admission.Evidence, rootErr error, nonEscalating bool) bool {
	return l.put(ip, challengeEntry{
		Reason: reason, FindingID: findingID, Check: check, Root: root, RootErr: rootErr,
		NonEscalating: nonEscalating,
	}, duration, false)
}

// AddCentral challenges ip on central intelligence alone, without timeout
// escalation. It never replaces a local challenge, expired or not: an
// unswept local challenge still owes its timeout block. It reports whether
// it wrote.
func (l *IPList) AddCentral(ip, reason string, duration time.Duration) bool {
	return l.put(ip, challengeEntry{Reason: reason, NonEscalating: true, Central: true}, duration, false)
}

// CentralOnly reports whether ip is challenged on central intelligence alone.
func (l *IPList) CentralOnly(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ips[canonicalIP(ip)].Central
}

// CentralIPs lists the addresses challenged on central intelligence alone.
func (l *IPList) CentralIPs() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for ip, e := range l.ips {
		if e.Central {
			out = append(out, ip)
		}
	}
	return out
}

// ContainsLocal reports whether a local challenge already answers this address.
func (l *IPList) ContainsLocal(ip string) bool {
	return l.CoversLocal(ip, time.Time{})
}

// CoversLocal checks membership and completion together. A pass between
// routing and the block decision answers the finding that prompted it.
func (l *IPList) CoversLocal(ip string, observed time.Time) bool {
	ip = canonicalIP(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	e, listed := l.ips[ip]
	return listed && !e.Central || !observed.IsZero() && !l.passes[ip].Before(observed)
}

func (l *IPList) put(ip string, e challengeEntry, duration time.Duration, replaceLocal bool) bool {
	ip = canonicalIP(ip)
	l.gateMu.Lock()
	l.mu.Lock()
	if cur, listed := l.ips[ip]; !replaceLocal && listed && !cur.Central && (e.NonEscalating || !cur.NonEscalating) {
		l.mu.Unlock()
		l.gateMu.Unlock()
		return false
	}
	e.ExpiresAt = time.Now().Add(duration)
	l.ips[ip] = e
	gate := l.gate
	reload := l.nginxReload
	l.mu.Unlock()

	changed := l.flush()
	if gate != nil {
		if err := gate.Allow(ip, duration); err != nil {
			fmt.Fprintf(os.Stderr, "challenge: port-gate allow %s: %v\n", ip, err)
		}
	}
	l.gateMu.Unlock()
	l.reloadNginx(changed, reload)
	return true
}

// Remove stops challenging an IP without recording a pass.
func (l *IPList) Remove(ip string) { l.remove(ip, time.Time{}, false) }

// MarkPassed takes a challenged address off the list and remembers the pass.
// It reports false when the address was not listed, so concurrent completions
// of one challenge count once.
func (l *IPList) MarkPassed(ip string) bool { return l.remove(ip, time.Now(), false) }

// LiftCentral stops a challenge resting on central intelligence alone,
// without recording a pass. It reports false, changing nothing, when ip
// is not listed or a local challenge answers it.
func (l *IPList) LiftCentral(ip string) bool { return l.remove(ip, time.Time{}, true) }

func (l *IPList) remove(ip string, passedAt time.Time, centralOnly bool) bool {
	ip = canonicalIP(ip)
	l.gateMu.Lock()
	l.mu.Lock()
	if e, listed := l.ips[ip]; !listed || (centralOnly && !e.Central) {
		l.mu.Unlock()
		l.gateMu.Unlock()
		return false
	}
	delete(l.ips, ip)
	if !passedAt.IsZero() && passedAt.After(l.passes[ip]) {
		l.passes[ip] = passedAt
	}
	gate := l.gate
	reload := l.nginxReload
	store := l.passStore
	l.mu.Unlock()

	changed := l.flush()
	// Only revoke the kernel gate for an IP that was actually on the list: the
	// gate element is created alongside the entry (Add -> Allow), so an IP that
	// was never listed has no element to delete. Without this guard, verified
	// crawlers -- which bypass the gate and call Remove on every request -- make
	// the gate delete a nonexistent element and log an ENOENT error each time.
	if gate != nil {
		if err := gate.Revoke(ip); err != nil {
			fmt.Fprintf(os.Stderr, "challenge: port-gate revoke %s: %v\n", ip, err)
		}
	}
	l.gateMu.Unlock()
	l.reloadNginx(changed, reload)
	if !passedAt.IsZero() && store != nil {
		if err := store.PutChallengePass(ip, passedAt); err != nil {
			fmt.Fprintf(os.Stderr, "challenge: keep pass of %s: %v\n", ip, err)
		}
	}
	return true
}

// Contains returns true if the IP is currently on the challenge list.
func (l *IPList) Contains(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.ips[canonicalIP(ip)]
	return ok
}

// Count returns the number of IPs currently waiting on a challenge.
func (l *IPList) Count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.ips)
}

// ExpiredEntries removes expired entries and returns those eligible for escalation.
// The caller is expected to hard-block returned IPs. An address that passed
// within passEscalationGrace is not returned: it proved a browser and left.
func (l *IPList) ExpiredEntries() []ExpiredEntry {
	l.gateMu.Lock()
	l.mu.Lock()
	now := time.Now()
	forgetBefore := now.Add(-PassMemory)
	for ip, at := range l.passes {
		if !at.After(forgetBefore) {
			delete(l.passes, ip)
		}
	}
	var expired []ExpiredEntry
	removed := false
	for ip, entry := range l.ips {
		if now.After(entry.ExpiresAt) {
			// A delayed sweep cannot turn a timeout inside grace into a block.
			if !entry.NonEscalating && !l.passes[ip].Add(passEscalationGrace).After(entry.ExpiresAt) {
				expired = append(expired, ExpiredEntry{IP: ip, Reason: entry.Reason, FindingID: entry.FindingID, Check: entry.Check, Root: entry.Root, RootErr: entry.RootErr})
			}
			delete(l.ips, ip)
			removed = true
		}
	}
	writeMaps := removed || l.mapErr != nil
	changed := l.nginxReloadErr != nil
	reload := l.nginxReload
	ps := l.passStore
	prune := ps != nil && now.Sub(l.lastPassPrune) >= time.Hour
	if prune {
		l.lastPassPrune = now
	}
	l.mu.Unlock()
	if writeMaps {
		changed = l.flush() || changed
	}
	l.gateMu.Unlock()
	l.reloadNginx(changed, reload)
	// Reuse the store's time-based cleanup during normal maintenance, not
	// only at startup. Never evict a live pass to make room for another IP.
	if prune {
		if _, err := ps.ChallengePasses(forgetBefore); err != nil {
			fmt.Fprintf(os.Stderr, "challenge: expire passes: %v\n", err)
			l.mu.Lock()
			l.lastPassPrune = time.Time{}
			l.mu.Unlock()
		}
	}
	return expired
}

// CleanExpired removes expired entries without returning them.
// Use ExpiredEntries() instead when escalation is needed.
func (l *IPList) CleanExpired() {
	_ = l.ExpiredEntries()
}

// MapError reports why the webserver maps are stale or not loaded, or nil when
// they are current. While it is set, a listed visitor may never see the challenge.
func (l *IPList) MapError() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(l.mapErr, l.nginxReloadErr)
}

// flush writes the IP list to disk in each configured webserver format and
// keeps a failure in l.mapErr. The caller holds gateMu so the membership
// stays stable. It returns true when the Nginx include needs a reload.
func (l *IPList) flush() bool {
	ips := sortedIPKeys(l.ips)

	var sb strings.Builder
	sb.WriteString("# CSM Challenge IP list - auto-generated, do not edit\n")
	sb.WriteString("# Format: IP challenge (for Apache RewriteMap)\n")
	for _, ip := range ips {
		fmt.Fprintf(&sb, "%s challenge\n", ip)
	}
	err := writeMapFile(l.path, []byte(sb.String()))
	reload := false
	if strings.TrimSpace(l.nginxPath) != "" {
		var nginxErr error
		reload, nginxErr = l.flushNginx(ips)
		err = errors.Join(err, nginxErr)
	}
	l.mu.Lock()
	previous := l.mapErr
	l.mapErr = err
	l.mu.Unlock()
	// Log the change of state only: retries repeat every minute.
	if err != nil && previous == nil {
		fmt.Fprintf(os.Stderr, "challenge: web server map not written, listed visitors may not be challenged: %v\n", err)
	} else if err == nil && previous != nil {
		fmt.Fprintln(os.Stderr, "challenge: web server maps are current again")
	}
	return reload
}

func (l *IPList) flushNginx(ips []string) (bool, error) {
	var nginx strings.Builder
	nginx.WriteString("# CSM Challenge IP list - auto-generated, do not edit\n")
	nginx.WriteString("# Format: IP 1; (for Nginx map include)\n")
	for _, ip := range ips {
		fmt.Fprintf(&nginx, "%s 1;\n", ip)
	}
	changed, err := writeMapFileIfChanged(l.nginxPath, []byte(nginx.String()))
	reload := err == nil && (changed || l.nginxReloadOwed)
	l.nginxReloadOwed = err != nil
	return reload, err
}

func sortedIPKeys(ips map[string]challengeEntry) []string {
	keys := make([]string, 0, len(ips))
	for ip := range ips {
		keys = append(keys, ip)
	}
	sort.Strings(keys)
	return keys
}

func writeMapFileIfChanged(path string, data []byte) (bool, error) {
	// #nosec G304 -- path is the daemon-owned challenge map under /var/cache/csm
	// (DefaultNginxMapPath or operator-set via SetNginxMap), never
	// attacker-controlled. Read only to diff the rendered map and skip
	// rewrite when content is unchanged.
	if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, data) {
		return false, nil
	}
	return true, writeMapFile(path, data)
}

func ensureMapDir(path string) error {
	// /var/cache/csm must be world-readable so the webserver user
	// (www-data / nobody / lsws) can stat + read the map underneath.
	// The directory holds no sensitive data; only CSM-owned IP files
	// live inside.
	//
	// MkdirAll respects the process umask, so on cPanel/CloudLinux
	// hosts where csm.service inherits umask 027 the directory ends
	// up at 0o750 and the webserver gets EACCES on the RewriteMap.
	// Explicit Chmod after creation forces the mode the integration
	// requires regardless of umask.
	mapDir := filepath.Dir(path)
	// #nosec G301 -- world-readable rationale above.
	if err := os.MkdirAll(mapDir, 0o755); err != nil {
		return err
	}
	// #nosec G302 -- same world-readable rationale; needed for the
	// webserver user to stat into the directory and read the map.
	if err := os.Chmod(mapDir, 0o755); err != nil {
		return err
	}
	return nil
}

// EnsureMapFile creates a readable empty map when path is absent and leaves
// existing map contents intact. Apache validates txt: RewriteMap sources even
// when challenge mode is disabled, before an IPList would otherwise create the
// file.
func EnsureMapFile(path string) error {
	if err := ensureMapDir(path); err != nil {
		return err
	}
	// #nosec G302 G304 G703 -- path is the daemon-owned, webserver-readable challenge map.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		info, statErr := os.Lstat(path)
		if statErr != nil {
			return statErr
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("challenge map %s is not a regular file", path)
		}
		// #nosec G302 -- Apache/LSWS must be able to read the daemon-owned map.
		return os.Chmod(path, 0o644)
	}
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(path)
	}
	// OpenFile respects umask, so force the public read bits Apache needs.
	// #nosec G302 -- Apache/LSWS must be able to read the daemon-owned map.
	if err := f.Chmod(0o644); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func writeMapFile(path string, data []byte) error {
	if err := ensureMapDir(path); err != nil {
		return err
	}
	// #nosec G306 -- webservers read this daemon-owned IP map directly.
	return atomicio.AtomicWrite(path, 0o644, data)
}

func (l *IPList) reloadNginx(changed bool, reload func() error) {
	if !changed || reload == nil {
		return
	}
	l.mu.Lock()
	l.reloadsStarted++
	started := l.reloadsStarted
	l.mu.Unlock()
	err := reload()
	l.mu.Lock()
	// A reload that started later read a map at least as new.
	if started < l.reloadSettled {
		l.mu.Unlock()
		return
	}
	l.reloadSettled = started
	previous := l.nginxReloadErr
	l.nginxReloadErr = err
	l.mu.Unlock()
	// Log the change of state only: retries repeat every minute.
	if err != nil && previous == nil {
		fmt.Fprintf(os.Stderr, "challenge: nginx reload failed, listed visitors may not be challenged: %v\n", err)
	} else if err == nil && previous != nil {
		fmt.Fprintln(os.Stderr, "challenge: nginx has loaded the current map again")
	}
}
