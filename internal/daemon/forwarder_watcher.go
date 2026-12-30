//go:build linux

package daemon

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/store"
)

// valiasesDir is the inotify watch root. It is a var (not const) so
// tests can redirect it under t.TempDir() without touching the real
// /etc/valiases directory; mirrors cronSpoolWatchDir in fanotify.go.
var valiasesDir = "/etc/valiases"

// ForwarderWatcher watches /etc/valiases/ for changes using inotify.
type ForwarderWatcher struct {
	alertCh         chan<- alert.Finding
	knownForwarders func() []string // read on every change, nil for none
	inotifyFd       int
	queueHealthOnce sync.Once
	kernelQueue     *notificationQueue
}

// NewForwarderWatcher creates a watcher for the valiases directory.
func NewForwarderWatcher(alertCh chan<- alert.Finding, knownForwarders func() []string) (*ForwarderWatcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify_init1: %w", err)
	}

	_, err = unix.InotifyAddWatch(fd, valiasesDir, unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("inotify_add_watch(%s): %w", valiasesDir, err)
	}

	return &ForwarderWatcher{
		alertCh:         alertCh,
		knownForwarders: knownForwarders,
		inotifyFd:       fd,
	}, nil
}

// Run starts the watch loop. Blocks until stopCh is closed.
func (fw *ForwarderWatcher) Run(stopCh <-chan struct{}) {
	fw.initQueueHealth()
	defer func() { _ = fw.kernelQueue.close() }()
	buf := make([]byte, 4096)

	// Use a polling approach since inotify fd + stopCh coordination
	// requires either epoll or periodic polling. Keep it simple.
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			fw.readEvents(buf)
		}
	}
}

func (fw *ForwarderWatcher) readEvents(buf []byte) {
	fw.initQueueHealth()
	for {
		n, err := fw.kernelQueue.read(buf, fw.processEvents)
		if err != nil || n <= 0 {
			return // EAGAIN or error - no more events
		}
	}
}

func (fw *ForwarderWatcher) processEvents(buf []byte) {
	n := len(buf)
	offset := 0
	overflowed := false
	for offset < n {
		if offset+unix.SizeofInotifyEvent > n {
			break
		}
		// #nosec G103 -- inotify returns a packed binary stream;
		// reinterpretation is required and bounded by the SizeofInotifyEvent check above.
		event := (*unix.InotifyEvent)(unsafe.Pointer(&buf[offset]))
		if event.Mask&unix.IN_Q_OVERFLOW != 0 {
			fw.kernelQueue.losses.Lose(time.Now(), 1)
			overflowed = true
		}
		nameLen := int(event.Len)
		if nameLen > 0 && offset+unix.SizeofInotifyEvent+nameLen <= n {
			nameBytes := buf[offset+unix.SizeofInotifyEvent : offset+unix.SizeofInotifyEvent+nameLen]
			// Trim null bytes
			name := strings.TrimRight(string(nameBytes), "\x00")
			if name != "" && !strings.HasPrefix(name, ".") {
				fw.handleFileChange(name)
			}
		}
		offset += unix.SizeofInotifyEvent + nameLen
	}
	if overflowed {
		fw.rescan()
	}
}

// rescan checks every file, because lost events do not say what changed.
// Files with a known hash stay quiet.
func (fw *ForwarderWatcher) rescan() {
	entries, err := os.ReadDir(valiasesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] forwarder watcher: rescan after lost events: %v\n", ts(), err)
		return
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".") {
			fw.handleFileChange(entry.Name())
		}
	}
}

func (fw *ForwarderWatcher) handleFileChange(domain string) {
	path := filepath.Join(valiasesDir, domain)
	data, err := checks.ReadAccountFile(path)
	if finding, oversized := checks.OversizedFileFinding("email_suspicious_forwarder", path, err); oversized {
		fw.enqueue(domain, path, finding)
		return
	}
	if err != nil {
		return
	}
	entries, err := valiasEntries(data, domain)
	if err != nil {
		if finding, oversized := checks.OversizedFileFinding("email_suspicious_forwarder", path, err); oversized {
			fw.enqueue(domain, path, finding)
		}
		return
	}

	// Only the first audit can treat unknown files as install backlog.
	// Always parse the same snapshot that supplies the saved hash.
	includeExternal := true
	db := store.Global()
	key := "valiases:" + domain
	var current, includeKey, includeHash string
	if db != nil {
		current = fmt.Sprintf("%x", sha256.Sum256(data))
		old, found := db.GetForwarderHash(key)
		sameFile := found && old == current
		// A list can change without an edit to the alias file, and vice versa.
		includeKey, includeHash, _ = checks.ValiasIncludeState(db, domain, entries)
		sameList := includeKey == ""
		if !sameList {
			previous, known := db.GetForwarderHash(includeKey)
			sameList = known && previous == includeHash
		}
		if sameFile && sameList {
			return
		}
		entries = slices.DeleteFunc(entries, func(e checks.ValiasEntry) bool {
			if e.ListFile != "" {
				return sameList
			}
			return sameFile
		})
		includeExternal = found || db.GetMetaString("email:fwd_last_refresh") != ""
	}

	// The scheduled audit shares this hash. Leave it unchanged if any
	// alert was dropped so the audit can still report the change.
	delivered := true
	var known []string
	if fw.knownForwarders != nil {
		known = fw.knownForwarders()
	}
	findings := valiasEntryFindings(entries, path, loadLocalDomainsForWatcher(), known, includeExternal)
	for _, f := range findings {
		if !fw.enqueue(domain, path, f) {
			delivered = false
		}
	}
	if delivered && db != nil {
		_ = db.SetForwarderHash(key, current)
		if includeKey != "" {
			_ = db.SetForwarderHash(includeKey, includeHash)
		}
	}
}

func (fw *ForwarderWatcher) enqueue(domain, path string, f alert.Finding) bool {
	f.Timestamp = time.Now()
	f.FilePath = path
	f.Domain, f.TenantID = domain, checks.MailOwner(domain)
	f.Details += "\n(detected in realtime via inotify)"
	if alert.TryEnqueue(fw.alertCh, f) {
		return true
	}
	fmt.Fprintf(os.Stderr, "[%s] Warning: alert channel full, dropping forwarder finding for %s\n",
		time.Now().Format("2006-01-02 15:04:05"), domain)
	return false
}

// loadLocalDomainsForWatcher reads the host's local domain files.
func loadLocalDomainsForWatcher() map[string]bool {
	domains, _ := readLocalDomains()
	return domains
}
