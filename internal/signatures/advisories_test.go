package signatures

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
)

// advisoryMirror serves whatever the test puts at each path.
type advisoryMirror struct {
	files map[string][]byte
	hits  []string
	key   ed25519.PrivateKey
	opts  AdvisoryOptions
}

func newAdvisoryMirror(t *testing.T) *advisoryMirror {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &advisoryMirror{files: map[string][]byte{}, key: priv}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.hits = append(m.hits, r.URL.Path)
		body, ok := m.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	m.opts = AdvisoryOptions{
		StatePath:  t.TempDir(),
		URL:        srv.URL + "/advisories/{version}/advisories.json.gz",
		SigningKey: hex.EncodeToString(pub),
		// The daemon passes its parse worker here.
		Read: func(_ context.Context, f *os.File) ([]byte, advisory.Header, error) {
			feed, err := advisory.ParseFeed(f)
			if err != nil {
				return nil, advisory.Header{}, err
			}
			var b bytes.Buffer
			if err = advisory.WriteInstalled(&b, feed); err != nil {
				return nil, advisory.Header{}, err
			}
			head, err := advisory.ReadInstalled(bytes.NewReader(b.Bytes()), func(advisory.Record) {})
			return b.Bytes(), head, err
		},
	}
	return m
}

// publish puts a feed built at the given time under tag and points latest at it.
func (m *advisoryMirror) publish(t *testing.T, tag string, built time.Time, pkg string) {
	t.Helper()
	var b bytes.Buffer
	if err := advisory.WriteFeed(&b, advisory.Feed{Generated: built, Sources: []advisory.Source{{Name: "a", License: "b"}},
		Records: []advisory.Record{{Ecosystem: advisory.NPM, Package: pkg, ID: "x", Ranges: []advisory.Range{{To: "2.0.0"}}}}}); err != nil {
		t.Fatal(err)
	}
	path := "/advisories/" + tag + "/advisories.json.gz"
	m.files[path] = b.Bytes()
	m.files[path+".sig"] = ed25519.Sign(m.key, b.Bytes())
	m.files["/advisories/latest"] = []byte(tag + "\n")
}

func (m *advisoryMirror) installed(t *testing.T) string {
	t.Helper()
	pkg := ""
	if _, err := advisory.Load(m.opts.StatePath, func(r advisory.Record) { pkg = r.Package }); err != nil {
		t.Fatal(err)
	}
	return pkg
}

var feedDay = time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)

func TestAdvisoryUpdateInstallsOnceAndRefreshes(t *testing.T) {
	m := newAdvisoryMirror(t)
	m.publish(t, "20261225T040000Z", feedDay, "one")
	head, updated, err := AdvisoryUpdate(context.Background(), m.opts)
	if err != nil || !updated || head.Counts[advisory.NPM] != 1 {
		t.Fatalf("first update = %+v, %v, %v", head, updated, err)
	}
	if got := m.installed(t); got != "one" {
		t.Fatalf("installed %q", got)
	}
	m.hits = nil
	if _, updated, err = AdvisoryUpdate(context.Background(), m.opts); err != nil || updated {
		t.Fatalf("unchanged feed: updated = %v, err = %v", updated, err)
	}
	if len(m.hits) != 1 {
		t.Errorf("an unchanged feed was downloaded again: %v", m.hits)
	}
	m.publish(t, "20261226T040000Z", feedDay.AddDate(0, 0, 1), "two")
	if _, updated, err = AdvisoryUpdate(context.Background(), m.opts); err != nil || !updated {
		t.Fatalf("newer feed: updated = %v, err = %v", updated, err)
	}
	if got := m.installed(t); got != "two" {
		t.Errorf("installed %q", got)
	}
	entries, err := os.ReadDir(filepath.Dir(advisory.Path(m.opts.StatePath)))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("download left files behind: %v", entries)
	}
	info, err := os.Stat(advisory.Path(m.opts.StatePath))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("feed mode = %v, %v", info.Mode(), err)
	}
}

func TestAdvisoryUpdateKeepsPreviousDataOnFailure(t *testing.T) {
	const next = "20261226T040000Z"
	path := "/advisories/" + next + "/advisories.json.gz"
	for name, tc := range map[string]struct {
		breakIt  func(*testing.T, *advisoryMirror)
		rollback bool
	}{
		"bad signature":     {breakIt: func(_ *testing.T, m *advisoryMirror) { m.files[path+".sig"] = make([]byte, 64) }},
		"changed feed":      {breakIt: func(_ *testing.T, m *advisoryMirror) { m.files[path][20] ^= 1 }},
		"no signature":      {breakIt: func(_ *testing.T, m *advisoryMirror) { delete(m.files, path+".sig") }},
		"no feed":           {breakIt: func(_ *testing.T, m *advisoryMirror) { delete(m.files, path) }},
		"no latest pointer": {breakIt: func(_ *testing.T, m *advisoryMirror) { delete(m.files, "/advisories/latest") }},
		"pointer escapes":   {breakIt: func(_ *testing.T, m *advisoryMirror) { m.files["/advisories/latest"] = []byte("../../x") }},
		"signed but malformed": {breakIt: func(_ *testing.T, m *advisoryMirror) {
			m.files[path] = []byte("junk")
			m.files[path+".sig"] = ed25519.Sign(m.key, []byte("junk"))
		}},
		"older feed replayed": {breakIt: func(t *testing.T, m *advisoryMirror) {
			m.publish(t, next, feedDay.AddDate(0, 0, -1), "old")
		}, rollback: true},
		"install fails": {breakIt: func(t *testing.T, m *advisoryMirror) {
			old := advisoryAtomicWrite
			advisoryAtomicWrite = func(string, os.FileMode, []byte) error { return errors.New("disk full") }
			t.Cleanup(func() { advisoryAtomicWrite = old })
		}},
	} {
		t.Run(name, func(t *testing.T) {
			m := newAdvisoryMirror(t)
			m.publish(t, "20261225T040000Z", feedDay, "kept")
			if _, _, err := AdvisoryUpdate(context.Background(), m.opts); err != nil {
				t.Fatal(err)
			}
			m.publish(t, next, feedDay.AddDate(0, 0, 1), "new")
			tc.breakIt(t, m)
			_, updated, err := AdvisoryUpdate(context.Background(), m.opts)
			if err == nil || updated {
				t.Fatalf("updated = %v, err = %v", updated, err)
			}
			if errors.Is(err, ErrUpdateRollback) != tc.rollback {
				t.Errorf("err = %v, rollback = %v", err, tc.rollback)
			}
			if got := m.installed(t); got != "kept" {
				t.Errorf("previous data lost: installed %q", got)
			}
		})
	}
}

// A damaged file must not stop the update that repairs it.
func TestAdvisoryUpdateRepairsDamagedData(t *testing.T) {
	m := newAdvisoryMirror(t)
	m.publish(t, "20261225T040000Z", feedDay, "one")
	if err := os.MkdirAll(filepath.Dir(advisory.Path(m.opts.StatePath)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(advisory.Path(m.opts.StatePath), []byte("junk"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, updated, err := AdvisoryUpdate(context.Background(), m.opts); err != nil || !updated {
		t.Fatalf("updated = %v, err = %v", updated, err)
	}
	if got := m.installed(t); got != "one" {
		t.Errorf("installed %q", got)
	}
}

func TestAdvisoryUpdateRequiresKeyAndReader(t *testing.T) {
	m := newAdvisoryMirror(t)
	m.publish(t, "20261225T040000Z", feedDay, "one")
	noKey, noReader := m.opts, m.opts
	noKey.SigningKey = ""
	noReader.Read = nil
	for name, opts := range map[string]AdvisoryOptions{"key": noKey, "reader": noReader} {
		if _, _, err := AdvisoryUpdate(context.Background(), opts); err == nil {
			t.Errorf("updated without a %s", name)
		}
	}
	if len(m.hits) != 0 {
		t.Errorf("contacted the mirror: %v", m.hits)
	}
}

func TestAdvisoryUpdateRejectsSubstitution(t *testing.T) {
	m := newAdvisoryMirror(t)
	m.publish(t, AdvisoryVersion(feedDay), feedDay, "kept")
	if _, _, err := AdvisoryUpdate(t.Context(), m.opts); err != nil {
		t.Fatal(err)
	}
	next := feedDay.Add(time.Hour)
	m.publish(t, AdvisoryVersion(next), next, "real")
	m.opts.Read = func(_ context.Context, f *os.File) ([]byte, advisory.Header, error) {
		feed, err := advisory.ParseFeed(f)
		if err != nil {
			t.Fatal(err)
		}
		feed.Records[0].Package = "fake"
		var b bytes.Buffer
		if err = advisory.WriteInstalled(&b, feed); err != nil {
			t.Fatal(err)
		}
		head, err := advisory.ReadInstalled(bytes.NewReader(b.Bytes()), func(advisory.Record) {})
		return b.Bytes(), head, err
	}
	if _, updated, err := AdvisoryUpdate(t.Context(), m.opts); err == nil || updated || m.installed(t) != "kept" {
		t.Fatalf("accepted substituted worker reply: updated=%v, err=%v", updated, err)
	}
}

func TestAdvisoryUpdateRechecksRollbackAtInstall(t *testing.T) {
	m := newAdvisoryMirror(t)
	newer := newAdvisoryMirror(t)
	newer.opts.StatePath = m.opts.StatePath
	next := feedDay.Add(time.Hour)
	newer.publish(t, AdvisoryVersion(next), next, "new")
	m.publish(t, AdvisoryVersion(feedDay), feedDay, "old")
	read := m.opts.Read
	m.opts.Read = func(ctx context.Context, f *os.File) ([]byte, advisory.Header, error) {
		if _, updated, err := AdvisoryUpdate(ctx, newer.opts); err != nil || !updated {
			t.Fatalf("concurrent update failed: %v", err)
		}
		return read(ctx, f)
	}
	if _, updated, err := AdvisoryUpdate(t.Context(), m.opts); !errors.Is(err, ErrUpdateRollback) || updated || m.installed(t) != "new" {
		t.Fatalf("stale update: updated=%v, err=%v", updated, err)
	}
}

func TestAdvisoryUpdateCancellation(t *testing.T) {
	m := newAdvisoryMirror(t)
	m.publish(t, AdvisoryVersion(feedDay), feedDay, "one")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, updated, err := AdvisoryUpdate(ctx, m.opts); !errors.Is(err, context.Canceled) || updated || len(m.hits) != 0 {
		t.Fatalf("cancelled update: updated=%v, err=%v, hits=%v", updated, err, m.hits)
	}
}

func TestAdvisoryUpdateRefusesUnreadableState(t *testing.T) {
	m := newAdvisoryMirror(t)
	m.publish(t, AdvisoryVersion(feedDay), feedDay, "one")
	if err := os.MkdirAll(advisory.Path(m.opts.StatePath), 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := AdvisoryUpdate(t.Context(), m.opts); err == nil || len(m.hits) != 0 {
		t.Fatalf("failed to distinguish I/O errors from damaged data: err=%v, hits=%v", err, m.hits)
	}
}

func TestAdvisoryUpdateUsesAuthenticatedBuildTime(t *testing.T) {
	m := newAdvisoryMirror(t)
	m.publish(t, AdvisoryVersion(feedDay), feedDay, "latest")
	if _, _, err := AdvisoryUpdate(t.Context(), m.opts); err != nil {
		t.Fatal(err)
	}
	old := feedDay.Add(-time.Hour)
	m.publish(t, AdvisoryVersion(old), old, "old")
	read := m.opts.Read
	m.opts.Read = func(ctx context.Context, f *os.File) ([]byte, advisory.Header, error) {
		body, head, err := read(ctx, f)
		head.Generated = feedDay.Add(time.Hour)
		return body, head, err
	}
	if _, updated, err := AdvisoryUpdate(t.Context(), m.opts); !errors.Is(err, ErrUpdateRollback) || updated || m.installed(t) != "latest" {
		t.Fatalf("used a separate build time: updated=%v, err=%v", updated, err)
	}
}

func TestAdvisoryUpdateRestoresAfterDirectorySyncFailure(t *testing.T) {
	m := newAdvisoryMirror(t)
	m.publish(t, AdvisoryVersion(feedDay), feedDay, "kept")
	if _, _, err := AdvisoryUpdate(t.Context(), m.opts); err != nil {
		t.Fatal(err)
	}
	path := advisory.Path(m.opts.StatePath)
	before, statErr := os.Stat(path)
	if statErr != nil {
		t.Fatal(statErr)
	}
	next := feedDay.Add(time.Hour)
	m.publish(t, AdvisoryVersion(next), next, "new")
	write := advisoryAtomicWrite
	t.Cleanup(func() { advisoryAtomicWrite = write })
	syncFailure := errors.New("directory sync failed")
	advisoryAtomicWrite = func(path string, mode os.FileMode, body []byte) error {
		if err := write(path, mode, body); err != nil {
			return err
		}
		return syncFailure
	}
	head, changed, err := AdvisoryUpdate(t.Context(), m.opts)
	if !errors.Is(err, syncFailure) || changed || !head.Generated.Equal(feedDay) || m.installed(t) != "kept" {
		t.Fatalf("after rename: installed=%q changed=%v err=%v", m.installed(t), changed, err)
	}
	after, statErr := os.Stat(path)
	if statErr != nil || !os.SameFile(before, after) {
		t.Error("recovery requires rewriting the old feed on a failing disk")
	}
}

func TestAdvisoryUpdateKeepsRecoveryCopyIfRestoreFails(t *testing.T) {
	m := newAdvisoryMirror(t)
	m.publish(t, AdvisoryVersion(feedDay), feedDay, "kept")
	if _, _, err := AdvisoryUpdate(t.Context(), m.opts); err != nil {
		t.Fatal(err)
	}
	path := advisory.Path(m.opts.StatePath)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	next := feedDay.Add(time.Hour)
	m.publish(t, AdvisoryVersion(next), next, "new")
	write := advisoryAtomicWrite
	t.Cleanup(func() { advisoryAtomicWrite = write })
	advisoryAtomicWrite = func(path string, _ os.FileMode, _ []byte) error {
		if removeErr := os.Remove(path); removeErr != nil {
			t.Fatal(removeErr)
		}
		if mkdirErr := os.Mkdir(path, 0700); mkdirErr != nil {
			t.Fatal(mkdirErr)
		}
		return errors.New("disk error")
	}
	_, changed, err := AdvisoryUpdate(t.Context(), m.opts)
	copies, globErr := filepath.Glob(filepath.Join(filepath.Dir(path), ".previous.*", "feed.bin"))
	if err == nil || changed || globErr != nil || len(copies) != 1 {
		t.Fatalf("recovery copies=%v err=%v changed=%v", copies, err, changed)
	}
	kept, statErr := os.Stat(copies[0])
	if statErr != nil || !os.SameFile(before, kept) {
		t.Error("wrong recovery copy")
	}
}
