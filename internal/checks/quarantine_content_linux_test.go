//go:build linux

package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// quarantineMove is a detected file and the response that moves it.
type quarantineMove struct {
	path    string
	state   string
	leased  bool
	respond func() string
}

const confirmedShell = "<?php system($_POST['command']);\n"

func reported(findings []alert.Finding) string {
	var out []string
	for _, f := range findings {
		out = append(out, f.Message+" "+f.Details)
	}
	return strings.Join(out, "; ")
}

func automaticMove(t *testing.T, check, rel, body string) quarantineMove {
	t.Helper()
	cfg, homes := fileResponseFixture(t, "")
	f := responseFile(t, homes, "alice", rel, []byte(body))
	f.Check = check
	if IsContentReverifiable(check) && body != wholeFileShell {
		f.ContentSHA256, f.DetectLogic = FileContentSHA256(f.FilePath), ContentDetectionVersion()
	}
	return quarantineMove{path: f.FilePath, state: cfg.StatePath, respond: func() string {
		return reported(AutoQuarantineFiles(cfg, []alert.Finding{f}))
	}}
}

func confirmedMove(t *testing.T, body string, head int) quarantineMove {
	t.Helper()
	cfg, homes := fileResponseFixture(t, "")
	f := responseFile(t, homes, "alice", "a.php", []byte(body))
	f.Check = "webshell_content_realtime"
	event, err := os.Open(f.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = event.Close() })
	scanned, err := event.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return quarantineMove{path: f.FilePath, state: cfg.StatePath, leased: true, respond: func() string {
		_, ok, paused := InlineQuarantineConfirmedPHPGatedIdentifiedFD(cfg, &f, f.FilePath, []byte(body[:head]), scanned, int(event.Fd()))
		return fmt.Sprintf("ok=%t paused=%v", ok, paused != nil)
	}}
}

func scanHomeMove(t *testing.T, check, rel, body string) quarantineMove {
	t.Helper()
	root, _ := redirectQuarantineForFullScan(t)
	path := filepath.Join(root, "alice", rel)
	writeQuarantineSource(t, path, body)
	f := alert.Finding{Severity: alert.Critical, Check: check, FilePath: path, Message: "x"}
	return quarantineMove{path: path, respond: func() string {
		result, eligible := SiteTarget{}.QuarantineFindingFile(f)
		return fmt.Sprintf("eligible=%t %+v", eligible, result)
	}}
}

func scanSiteMove(t *testing.T, rel, body string) quarantineMove {
	t.Helper()
	h := newAccountSiteHost(t)
	path := h.put(t, rel, body)
	f := h.siteFinding(t, RunAccountScan(h.cfg, nil, "bob"), rel)
	return quarantineMove{path: path, respond: func() string {
		result, eligible := h.operator(f.Site).QuarantineFindingFile(f)
		return fmt.Sprintf("eligible=%t %+v", eligible, result)
	}}
}

func writeQuarantineSource(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func leasedMove(m quarantineMove) quarantineMove { m.leased = true; return m }

// quarantineMoves has every caller that moves a regular file.
var quarantineMoves = []struct {
	name string
	make func(t *testing.T) quarantineMove
}{
	{"realtime confirmed php", func(t *testing.T) quarantineMove {
		return confirmedMove(t, confirmedShell, len(confirmedShell))
	}},
	{"realtime confirmed php head", func(t *testing.T) quarantineMove {
		return confirmedMove(t, confirmedShell+strings.Repeat("// rest\n", 100), len(confirmedShell))
	}},
	{"realtime signature", func(t *testing.T) quarantineMove {
		cfg, homes := fileResponseFixture(t, "")
		body := []byte(generateHighEntropyPHP(8000))
		f := responseFile(t, homes, "alice", "a.php", body)
		f.Check, f.Details = "signature_match_realtime", "Category: dropper\nDescription: x\nMatched: goto"
		f.ContentSHA256 = hashBytes(body)
		scanned, err := os.Stat(f.FilePath)
		if err != nil {
			t.Fatal(err)
		}
		return quarantineMove{path: f.FilePath, state: cfg.StatePath, respond: func() string {
			_, ok, _ := InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, body, scanned)
			return fmt.Sprintf("ok=%t", ok)
		}}
	}},
	{"scheduled binary", func(t *testing.T) quarantineMove {
		return automaticMove(t, "backdoor_binary", "miner", "\x7fELF not really\n")
	}},
	{"scheduled php", func(t *testing.T) quarantineMove {
		return automaticMove(t, "obfuscated_php", "a.php", criticalPHP)
	}},
	{"scheduled whole-file plugin", func(t *testing.T) quarantineMove {
		return leasedMove(automaticMove(t, "obfuscated_php", "wp-content/plugins/example/includes/index.php", wholeFileShell))
	}},
	{"escalated php", func(t *testing.T) quarantineMove {
		m := automaticMove(t, "obfuscated_php_realtime", "a.php", escalationCriticalPHP)
		cfg := escalationConfig()
		cfg.StatePath = m.state
		m.respond = func() string {
			rows := EscalateRealtimePHP(cfg, []alert.Finding{realtimePHPFinding("obfuscated_php_realtime", m.path)})
			return fmt.Sprintf("%d escalated; ", len(rows)) + reported(AutoQuarantineFiles(cfg, rows))
		}
		return m
	}},
	{"removed file written back", func(t *testing.T) quarantineMove {
		cfg, homes := fileResponseFixture(t, "")
		withActionSink(t)
		path := responseFile(t, homes, "alice", "a.php", []byte("removed content")).FilePath
		snapshot := actionlog.Stat(path)
		rememberRemovedFile(path, snapshot.Digest, snapshot.Size, "quarantine")
		f := restoredFinding(path)
		return quarantineMove{path: path, state: cfg.StatePath, leased: true, respond: func() string {
			return reported(AutoQuarantineFiles(cfg, []alert.Finding{f}))
		}}
	}},
	{"scan home", func(t *testing.T) quarantineMove {
		return scanHomeMove(t, "webshell", "public_html/a.php", "dormant malware")
	}},
	{"scan home whole-file plugin", func(t *testing.T) quarantineMove {
		return leasedMove(scanHomeMove(t, "obfuscated_php", "public_html/wp-content/plugins/example/index.php", wholeFileShell))
	}},
	{"scan site", func(t *testing.T) quarantineMove { return scanSiteMove(t, "var/www/c/c99.php", "<?php // scanned\n") }},
	{"scan site whole-file plugin", func(t *testing.T) quarantineMove {
		return leasedMove(scanSiteMove(t, "var/www/c"+pluginFile, wholeFileShell+"// https://pastebin.com/raw/abc\n"))
	}},
	{"manual fix", func(t *testing.T) quarantineMove {
		root, _ := redirectQuarantineForFullScan(t)
		path := filepath.Join(root, "alice", "public_html", "a.php")
		writeQuarantineSource(t, path, "dormant malware")
		return quarantineMove{path: path, respond: func() string { return fmt.Sprintf("%+v", fixQuarantine(path)) }}
	}},
}

// quarantineSteps are the points between detection and unlink where another
// process can act.
var quarantineSteps = []struct {
	name string
	at   func(t *testing.T, act func())
}{
	{"after detection", func(_ *testing.T, act func()) { act() }},
	{"during admission", func(t *testing.T, act func()) {
		prev := writeFileResponseState
		t.Cleanup(func() { writeFileResponseState = prev })
		writeFileResponseState = func(path string, mode os.FileMode, v any) error { act(); return prev(path, mode, v) }
	}},
	{"after open", func(t *testing.T, act func()) {
		prev := quarantineBeforeLease
		t.Cleanup(func() { quarantineBeforeLease = prev })
		quarantineBeforeLease = func(string) error { act(); return nil }
	}},
	{"after copy", func(t *testing.T, act func()) {
		prev := quarantineCopyByFD
		t.Cleanup(func() { quarantineCopyByFD = prev })
		quarantineCopyByFD = func(fd *os.File, dst string, meta []byte, size int64) error {
			err := prev(fd, dst, meta, size)
			act()
			return err
		}
	}},
	{"after capture", func(t *testing.T, act func()) {
		prev := quarantineBeforeCapturedUnlink
		t.Cleanup(func() { quarantineBeforeCapturedUnlink = prev })
		quarantineBeforeCapturedUnlink = func(string) error { act(); return nil }
	}},
}

// handle names the inode of path wherever it is moved. It takes no part in
// leases.
func handle(t *testing.T, path string) string {
	t.Helper()
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fmt.Sprintf("/proc/self/fd/%d", fd)
}

func onlyQuarantineRecord(t *testing.T) (QuarantineMeta, []byte) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(quarantineDir, "*.meta"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("records %q, %v", paths, err)
	}
	data, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	var meta QuarantineMeta
	if err = json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(strings.TrimSuffix(paths[0], ".meta"))
	if err != nil {
		t.Fatal(err)
	}
	return meta, content
}

// The judged content goes, and the record has the attributes at the move.
func TestQuarantineRecordsAttributesAtTheMove(t *testing.T) {
	at := time.Unix(1_600_000_000, 0)
	changes := map[string]func(file, dir string) error{
		"mode": func(file, _ string) error { return os.Chmod(file, 0o640) },
		"time": func(file, _ string) error { return os.Chtimes(file, at, at) },
		"link": func(file, dir string) error {
			return unix.Linkat(unix.AT_FDCWD, file, unix.AT_FDCWD, filepath.Join(dir, "link"), unix.AT_SYMLINK_FOLLOW)
		},
	}
	for _, move := range quarantineMoves {
		for _, step := range quarantineSteps {
			for name, change := range changes {
				t.Run(move.name+"/"+step.name+"/"+name, func(t *testing.T) {
					m := move.make(t)
					body, err := os.ReadFile(m.path)
					if err != nil {
						t.Fatal(err)
					}
					file, dir, acted := handle(t, m.path), filepath.Dir(m.path), false
					step.at(t, func() {
						if acted {
							return
						}
						acted = true
						if err := change(file, dir); err != nil {
							t.Error(err)
						}
					})
					report := m.respond()
					if !acted {
						t.Skip("this move has no such step")
					}
					if _, err := os.Lstat(m.path); !os.IsNotExist(err) {
						t.Fatalf("not moved: %s", report)
					}
					meta, kept := onlyQuarantineRecord(t)
					if !bytes.Equal(kept, body) {
						t.Errorf("quarantine has %q, want %q", kept, body)
					}
					if meta.OriginalPath != m.path || meta.Reason == "" || meta.Size != int64(len(body)) {
						t.Errorf("record lost a field: %+v", meta)
					}
					if m.state != "" && strings.HasPrefix(move.name, "scheduled") && meta.FindingID == "" {
						t.Errorf("record lost the finding: %+v", meta)
					}
					if name == "mode" && meta.Mode != "-rw-r-----" {
						t.Errorf("record has mode %s", meta.Mode)
					}
					if name == "time" && !meta.OriginalModTime.Equal(at) {
						t.Errorf("record has time %s", meta.OriginalModTime)
					}
				})
			}
		}
	}
}

// Content decides, whatever the attributes are.
func TestQuarantineDecidesOnContent(t *testing.T) {
	for _, move := range quarantineMoves {
		for _, how := range []string{"mode", "time"} {
			t.Run(move.name+"/"+how, func(t *testing.T) {
				m := move.make(t)
				file := handle(t, m.path)
				var quit atomic.Bool
				started, done := make(chan struct{}), make(chan struct{})
				go func() {
					defer close(done)
					for i := 0; !quit.Load(); i++ {
						if how == "mode" {
							_ = os.Chmod(file, 0o600+os.FileMode(i%2)*0o40)
						} else {
							at := time.Unix(int64(1_600_000_000+i%1000), 0)
							_ = os.Chtimes(file, at, at)
						}
						if i == 10 {
							close(started)
						}
					}
				}()
				<-started
				report := m.respond()
				quit.Store(true)
				<-done
				if _, err := os.Lstat(m.path); !os.IsNotExist(err) {
					t.Fatalf("not moved: %s", report)
				}
			})
		}
	}
}

// contentEdits change a file the response already decided on. All but append
// and truncate keep size and mtime.
var contentEdits = []struct {
	name string
	edit func(f *os.File, body []byte) error
}{
	{"rewrite", func(f *os.File, body []byte) error {
		_, err := f.WriteAt([]byte{body[0] ^ 1}, 0)
		return err
	}},
	{"append", func(f *os.File, body []byte) error {
		_, err := f.WriteAt([]byte("more"), int64(len(body)))
		return err
	}},
	{"truncate", func(f *os.File, body []byte) error { return f.Truncate(int64(len(body) - 3)) }},
	{"truncate and extend", func(f *os.File, body []byte) error {
		if err := f.Truncate(int64(len(body) - 3)); err != nil {
			return err
		}
		return f.Truncate(int64(len(body)))
	}},
}

func TestQuarantineKeepsContentNobodyJudged(t *testing.T) {
	for _, move := range quarantineMoves {
		for _, step := range quarantineSteps {
			for _, held := range []string{"nothing", "descriptor", "mapping"} {
				for _, edit := range contentEdits {
					t.Run(fmt.Sprintf("%s/%s/%s/holds %s", move.name, step.name, edit.name, held), func(t *testing.T) {
						if step.name == "after detection" && !strings.HasPrefix(move.name, "realtime") {
							t.Skip("the response judges the file again")
						}
						if held == "mapping" && edit.name != "rewrite" {
							t.Skip("a mapping cannot change the size")
						}
						if step.name == "during admission" && move.name == "scheduled whole-file plugin" {
							t.Skip("the cleaner judges the file after admission")
						}
						m := move.make(t)
						info, err := os.Stat(m.path)
						if err != nil {
							t.Fatal(err)
						}
						body, err := os.ReadFile(m.path)
						if err != nil {
							t.Fatal(err)
						}
						file := handle(t, m.path)
						var writer *os.File
						if held != "nothing" {
							if writer, err = os.OpenFile(m.path, os.O_RDWR, 0); err != nil {
								t.Fatal(err)
							}
							defer writer.Close()
						}
						var mapped []byte
						if held == "mapping" {
							if mapped, err = unix.Mmap(int(writer.Fd()), 0, len(body), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED); err != nil {
								t.Fatal(err)
							}
							defer func() { _ = unix.Munmap(mapped) }()
							// The mapping alone must be enough to change the file.
							_ = writer.Close()
						}
						var edited []byte
						acted := false
						step.at(t, func() {
							if acted {
								return
							}
							acted = true
							if mapped != nil {
								mapped[0] ^= 1
								edited = bytes.Clone(mapped)
								if err = os.Chtimes(file, info.ModTime(), info.ModTime()); err != nil {
									t.Error(err)
								}
								return
							}
							w := writer
							if w == nil {
								// A held lease turns this open away.
								w, err = os.OpenFile(file, os.O_RDWR|unix.O_NONBLOCK, 0)
								if errors.Is(err, unix.EWOULDBLOCK) {
									return
								}
								if err != nil {
									t.Error(err)
									return
								}
								defer w.Close()
							}
							if err := edit.edit(w, body); err != nil {
								t.Error(err)
							}
							if err := os.Chtimes(file, info.ModTime(), info.ModTime()); err != nil {
								t.Error(err)
							}
							now, err := w.Stat()
							if err != nil {
								t.Fatal(err)
							}
							edited = make([]byte, now.Size())
							if _, err := w.ReadAt(edited, 0); err != nil {
								t.Error(err)
							}
						})
						report := m.respond()
						if edited == nil {
							// Nothing changed, so a move must have the judged content.
							if _, err := os.Lstat(m.path); os.IsNotExist(err) {
								if _, kept := onlyQuarantineRecord(t); !bytes.Equal(kept, body) {
									t.Errorf("quarantine has %q", kept)
								}
							}
							return
						}
						early := step.name == "after detection" || step.name == "during admission"
						sameHead := move.name == "realtime confirmed php head" && bytes.Equal(edited[:len(confirmedShell)], body[:len(confirmedShell)])
						if early && (sameHead || move.name == "scheduled binary" || move.name == "scheduled php") {
							// The response reads the file after its admission. A
							// file that still has the verdict must be complete.
							if _, err := os.Lstat(m.path); os.IsNotExist(err) {
								if _, kept := onlyQuarantineRecord(t); !bytes.Equal(kept, edited) {
									t.Errorf("quarantine has %q, want %q", kept, edited)
								}
							}
							return
						}
						if got, err := os.ReadFile(m.path); err != nil || !bytes.Equal(got, edited) {
							t.Fatalf("the edited file has %q, %v; %s", got, err, report)
						}
						if copies, _ := filepath.Glob(filepath.Join(quarantineDir, "2*")); len(copies) != 0 {
							t.Errorf("copies left: %q", copies)
						}
					})
				}
			}
		}
	}
}

// failedResponses counts what pauses automatic responses for every account.
func failedResponses(t *testing.T, state string) int {
	t.Helper()
	got, err := readFileResponseState(filepath.Join(state, fileResponseStateName), time.Now())
	if err != nil || len(got.Attempts) != 1 {
		t.Fatalf("%+v, %v", got, err)
	}
	if got.Attempts[0].Failed {
		return 1
	}
	return 0
}

// The name is taken while the file waits for its unlink, and the file has new
// content. Both stay, and the host-wide count of failures does not grow.
func TestQuarantineRefusesWhenBothNamesHaveNewContent(t *testing.T) {
	m := automaticMove(t, "backdoor_binary", "miner", "detected content")
	writer, err := os.OpenFile(m.path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	prev := quarantineBeforeCapturedUnlink
	t.Cleanup(func() { quarantineBeforeCapturedUnlink = prev })
	quarantineBeforeCapturedUnlink = func(path string) error {
		if _, err := writer.WriteAt([]byte("REWRITES"), 0); err != nil {
			return err
		}
		return os.WriteFile(path, []byte("another file"), 0o600)
	}
	m.respond()
	if got, err := os.ReadFile(m.path); err != nil || string(got) != "another file" {
		t.Errorf("the new file has %q, %v", got, err)
	}
	staged, _ := filepath.Glob(filepath.Join(filepath.Dir(m.path), ".csm-restore-*", "captured"))
	if len(staged) != 1 {
		t.Fatalf("captured files %q", staged)
	}
	if got, err := os.ReadFile(staged[0]); err != nil || string(got) != "REWRITES content" {
		t.Errorf("the captured file has %q, %v", got, err)
	}
	if failedResponses(t, m.state) != 0 {
		t.Error("counted as a failure")
	}
}

// Without a readable copy or a current record the file goes back, as a failure.
func TestQuarantineStorageErrorIsAFailure(t *testing.T) {
	for name, damage := range map[string]func(file, qPath string) error{
		"copy":          func(_, qPath string) error { return os.Remove(qPath) },
		"copy and name": func(string, string) error { return nil }, // done while copying
		"record": func(file, qPath string) error {
			return errors.Join(os.Chmod(file, 0o640), os.Remove(qPath+".meta"), os.Mkdir(qPath+".meta", 0o700))
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := automaticMove(t, "backdoor_binary", "miner", "detected content")
			file := handle(t, m.path)
			elsewhere := filepath.Join(filepath.Dir(m.path), "elsewhere")
			if name == "copy and name" {
				prev := quarantineCopyByFD
				t.Cleanup(func() { quarantineCopyByFD = prev })
				quarantineCopyByFD = func(fd *os.File, dst string, meta []byte, size int64) error {
					return errors.Join(prev(fd, dst, meta, size), os.Remove(dst), os.Rename(m.path, elsewhere))
				}
			}
			prev := quarantineBeforeCapturedUnlink
			t.Cleanup(func() { quarantineBeforeCapturedUnlink = prev })
			quarantineBeforeCapturedUnlink = func(string) error {
				copies, err := filepath.Glob(filepath.Join(quarantineDir, "*_miner"))
				if err != nil || len(copies) != 1 {
					return fmt.Errorf("copies %q, %v", copies, err)
				}
				if err := damage(file, copies[0]); err != nil {
					t.Error(err)
				}
				return nil
			}
			report := m.respond()
			if failedResponses(t, m.state) != 1 {
				t.Errorf("not counted as a failure: %s", report)
			}
			if name == "copy and name" {
				return // the file is where the account moved it
			}
			if got, err := os.ReadFile(m.path); err != nil || string(got) != "detected content" {
				t.Fatalf("the file has %q, %v; %s", got, err, report)
			}
			if left, _ := filepath.Glob(filepath.Join(quarantineDir, "2*")); len(left) != 0 {
				t.Errorf("left in quarantine: %q", left)
			}
		})
	}
}

// A write during the copy is undone before the source is checked again.
func TestQuarantineRefusesAMixedCopy(t *testing.T) {
	for _, move := range quarantineMoves {
		t.Run(move.name, func(t *testing.T) {
			m := move.make(t)
			body, err := os.ReadFile(m.path)
			if err != nil {
				t.Fatal(err)
			}
			writer, err := os.OpenFile(m.path, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			mixed := false
			prev := quarantineCopyByFD
			t.Cleanup(func() { quarantineCopyByFD = prev })
			quarantineCopyByFD = func(fd *os.File, dst string, meta []byte, size int64) error {
				mixed = true
				if _, err := writer.WriteAt([]byte("X"), 0); err != nil {
					return err
				}
				if err := prev(fd, dst, meta, size); err != nil {
					return err
				}
				_, err := writer.WriteAt(body[:1], 0)
				return err
			}
			report := m.respond()
			if got, err := os.ReadFile(m.path); err != nil || !bytes.Equal(got, body) {
				t.Fatalf("mixed=%t: the file has %q, %v; %s", mixed, got, err, report)
			}
			if copies, _ := filepath.Glob(filepath.Join(quarantineDir, "2*")); len(copies) != 0 {
				t.Errorf("copies left: %q", copies)
			}
		})
	}
}

// Another name keeps what is written to it after the move.
func TestQuarantineLeavesOtherLinksAlone(t *testing.T) {
	m := automaticMove(t, "backdoor_binary", "miner", "detected content")
	link := filepath.Join(filepath.Dir(m.path), "link")
	if err := os.Link(m.path, link); err != nil {
		t.Fatal(err)
	}
	prev := quarantineBeforeSourceSync
	t.Cleanup(func() { quarantineBeforeSourceSync = prev })
	quarantineBeforeSourceSync = func(string) error { return os.WriteFile(link, []byte("new content"), 0o600) }
	report := m.respond()
	if _, err := os.Lstat(m.path); !os.IsNotExist(err) {
		t.Fatalf("not moved: %s", report)
	}
	if got, err := os.ReadFile(link); err != nil || string(got) != "new content" {
		t.Errorf("the link has %q, %v", got, err)
	}
	if _, kept := onlyQuarantineRecord(t); string(kept) != "detected content" {
		t.Errorf("quarantine has %q", kept)
	}
}

// A repaired file is judged on its content.
func TestQuarantineSparesRepairedPHP(t *testing.T) {
	m := automaticMove(t, "obfuscated_php", "a.php", criticalPHP)
	repaired := "<?php echo 'site';\n"
	if err := os.WriteFile(m.path, []byte(repaired), 0o600); err != nil {
		t.Fatal(err)
	}
	file := handle(t, m.path)
	var quit atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; !quit.Load(); i++ {
			_ = os.Chmod(file, 0o600+os.FileMode(i%2)*0o40)
		}
	}()
	for range 20 {
		m.respond()
	}
	quit.Store(true)
	<-done
	if got, err := os.ReadFile(m.path); err != nil || string(got) != repaired {
		t.Fatalf("repaired file has %q, %v", got, err)
	}
}

// A large file is moved only as it was detected.
func TestQuarantineRefusesAChangedLargeFile(t *testing.T) {
	for _, kind := range []string{"name", "confirmed php"} {
		for i, step := range quarantineSteps {
			for _, edit := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/edit %t", kind, step.name, edit), func(t *testing.T) {
					cfg, homes := fileResponseFixture(t, "")
					f := responseFile(t, homes, "alice", "a.php", []byte(confirmedShell))
					if err := os.Truncate(f.FilePath, contentFingerprintMaxBytes+1); err != nil {
						t.Fatal(err)
					}
					info, err := os.Stat(f.FilePath)
					if err != nil {
						t.Fatal(err)
					}
					if i == 0 && kind == "name" {
						t.Skip("the finding does not name the content")
					}
					file, acted := handle(t, f.FilePath), false
					step.at(t, func() {
						if acted || !edit {
							return
						}
						acted = true
						time.Sleep(20 * time.Millisecond) // past a coarse clock tick
						w, err := os.OpenFile(file, os.O_WRONLY|unix.O_NONBLOCK, 0)
						if errors.Is(err, unix.EWOULDBLOCK) {
							return // the lease turns this away and is broken by it
						}
						if err != nil {
							t.Error(err)
							return
						}
						_, err = w.WriteAt([]byte("X"), contentFingerprintMaxBytes)
						if err = errors.Join(err, w.Close(), os.Chtimes(file, info.ModTime(), info.ModTime())); err != nil {
							t.Error(err)
						}
					})
					report := ""
					if kind == "name" {
						report = reported(AutoQuarantineFiles(cfg, []alert.Finding{f}))
					} else {
						f.Check = "webshell_content_realtime"
						_, ok, _ := InlineQuarantineConfirmedPHPGatedIdentified(cfg, &f, f.FilePath, []byte(confirmedShell), info)
						report = fmt.Sprintf("ok=%t", ok)
					}
					if _, err := os.Lstat(f.FilePath); os.IsNotExist(err) == edit {
						t.Fatalf("source %v; %s", err, report)
					}
				})
			}
		}
	}
}

// Without the detector's descriptor, too, an edited file stays.
func TestConfirmedPHPWithoutADescriptor(t *testing.T) {
	for _, edit := range []bool{false, true} {
		t.Run(fmt.Sprintf("edit %t", edit), func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			f := responseFile(t, homes, "alice", "a.php", []byte(confirmedShell+"// tail"))
			f.Check = "webshell_content_realtime"
			info, err := os.Stat(f.FilePath)
			if err != nil {
				t.Fatal(err)
			}
			if edit {
				time.Sleep(20 * time.Millisecond) // past a coarse clock tick
				if err := errors.Join(os.WriteFile(f.FilePath, []byte(confirmedShell+"// edit"), 0o600), os.Chtimes(f.FilePath, info.ModTime(), info.ModTime())); err != nil {
					t.Fatal(err)
				}
			}
			_, ok, _ := InlineQuarantineConfirmedPHPGatedIdentified(cfg, &f, f.FilePath, []byte(confirmedShell), info)
			if _, err := os.Lstat(f.FilePath); ok == edit || os.IsNotExist(err) == edit {
				t.Fatalf("moved=%t, source %v", ok, err)
			}
		})
	}
}

// Stopping the process comes before the file is opened. The test holds a
// lease, which any open would break.
func TestKillAndQuarantineStopsTheProcessFirst(t *testing.T) {
	root, _ := redirectQuarantineForFullScan(t)
	path := filepath.Join(root, "alice", "public_html", "miner")
	writeQuarantineSource(t, path, "miner")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = acquireQuarantineLease(f); err != nil {
		t.Skipf("no lease: %v", err)
	}
	prev := signalProcess
	t.Cleanup(func() { signalProcess = prev })
	signalled := false
	signalProcess = func(context.Context, int, syscall.Signal, func() error) error {
		signalled = true
		if err := requireQuarantineLease(f); err != nil {
			t.Errorf("the file was opened before the signal: %v", err)
		}
		releaseQuarantineLease(f)
		return nil
	}
	result := fixKillAndQuarantine(t.Context(), path, "PID: 4242")
	if !signalled || !result.Success {
		t.Fatalf("signalled=%t %+v", signalled, result)
	}
}

// A write that lands behind the reading position is found by a second read.
func TestQuarantineReadsAgainAfterAWrite(t *testing.T) {
	m := automaticMove(t, "backdoor_binary", "miner", "detected content")
	writer, err := os.OpenFile(m.path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	prev := quarantineAfterCapturedRead
	t.Cleanup(func() { quarantineAfterCapturedRead = prev })
	reads := 0
	quarantineAfterCapturedRead = func() {
		if reads++; reads == 1 {
			time.Sleep(20 * time.Millisecond) // past a coarse clock tick
			if _, err := writer.WriteAt([]byte("X"), 0); err != nil {
				t.Error(err)
			}
		}
	}
	report := m.respond()
	if got, err := os.ReadFile(m.path); err != nil || string(got) != "Xetected content" {
		t.Fatalf("after %d reads the file has %q, %v; %s", reads, got, err, report)
	}
}

// Every reader draws the same line, and names the same content the same way.
func TestContentIdentityLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.php")
	if err := os.WriteFile(path, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	seen, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	h := newAccountSiteHost(t)
	ctx := WithSiteRoots(ContextWithScanOptions(t.Context(), FullScanOptions(h.cfg, false)), h.cfg)
	for _, size := range []int64{contentFingerprintMaxBytes - 1, contentFingerprintMaxBytes, contentFingerprintMaxBytes + 1} {
		if err := os.Truncate(path, size); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		whole := scanFileIdentity(f, info)
		want := whole
		if size > contentFingerprintMaxBytes {
			want = ""
		}
		_, judged, err := readJudgedContent(path, info)
		if err != nil {
			t.Fatal(err)
		}
		if size < contentFingerprintMaxBytes {
			// The file has another size than the caller saw.
			if _, _, err := readJudgedContent(path, seen); !errors.Is(err, errFileResponseRefused) {
				t.Errorf("%d bytes: a file of another size was accepted: %v", size, err)
			}
		}
		event, eventErr := scannedEventIdentity(int(f.Fd()), []byte("content"), info)
		if eventErr != nil {
			t.Fatal(eventErr)
		}
		for name, got := range map[string]string{
			"response": judged,
			"event":    event,
			"scan":     accountFileIdentity(ctx, path, info),
		} {
			if got != want {
				t.Errorf("%d bytes: %s identity %q, want %q", size, name, got, want)
			}
		}
		if err := requireScannedContent(f, whole); err != nil {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
}

// Another process has the file open, maps it or opens it during the move. The
// judged content goes all the same.
func TestQuarantineMovesAFileInUse(t *testing.T) {
	uses := map[string]func(t *testing.T, path string){
		"read": func(t *testing.T, path string) {
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.Close() })
		},
		"write": func(t *testing.T, path string) {
			f, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.Close() })
		},
		"mapping": func(t *testing.T, path string) {
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			mapped, err := unix.Mmap(int(f.Fd()), 0, 1, unix.PROT_READ, unix.MAP_SHARED)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unix.Munmap(mapped) })
		},
		// A held lease turns this open away and is broken by it.
		"open": func(t *testing.T, path string) {
			f, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0)
			if err == nil {
				_ = f.Close()
			} else if !errors.Is(err, unix.EWOULDBLOCK) {
				t.Error(err)
			}
		},
	}
	for _, move := range quarantineMoves {
		for _, step := range quarantineSteps {
			for name, use := range uses {
				t.Run(move.name+"/"+step.name+"/"+name, func(t *testing.T) {
					m := move.make(t)
					if m.leased && name != "open" && (step.name == "after copy" || step.name == "after capture") {
						t.Skip("a held lease makes this wait")
					}
					body, err := os.ReadFile(m.path)
					if err != nil {
						t.Fatal(err)
					}
					file, acted := handle(t, m.path), false
					step.at(t, func() {
						if !acted {
							acted = true
							use(t, file)
						}
					})
					report := m.respond()
					if !acted {
						t.Skip("this move has no such step")
					}
					if _, err := os.Lstat(m.path); !os.IsNotExist(err) {
						t.Fatalf("not moved: %s", report)
					}
					if _, kept := onlyQuarantineRecord(t); !bytes.Equal(kept, body) {
						t.Errorf("quarantine has %q, want %q", kept, body)
					}
				})
			}
		}
	}
}

// A signature match moves the large file that was scanned.
func TestQuarantineOfALargeSignatureMatch(t *testing.T) {
	head := []byte(generateHighEntropyPHP(8000))
	for _, tc := range []struct {
		name   string
		moved  bool
		change func(path string, scanned os.FileInfo) error
	}{
		{"unchanged", true, func(string, os.FileInfo) error { return nil }},
		{"other mode", true, func(path string, _ os.FileInfo) error { return os.Chmod(path, 0o640) }},
		{"other time", false, func(path string, scanned os.FileInfo) error {
			at := scanned.ModTime().Add(time.Second)
			return os.Chtimes(path, at, at)
		}},
		{"other head", false, func(path string, scanned os.FileInfo) error {
			f, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				return err
			}
			_, err = f.WriteAt([]byte("X"), 0)
			return errors.Join(err, f.Close(), os.Chtimes(path, scanned.ModTime(), scanned.ModTime()))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			f := responseFile(t, homes, "alice", "a.php", head)
			f.Check, f.Details = "signature_match_realtime", "Category: dropper\nDescription: x\nMatched: goto"
			if err := os.Truncate(f.FilePath, contentFingerprintMaxBytes+1); err != nil {
				t.Fatal(err)
			}
			scanned, err := os.Stat(f.FilePath)
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond) // past a coarse clock tick
			if err = tc.change(f.FilePath, scanned); err != nil {
				t.Fatal(err)
			}
			_, moved, _ := InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, head, scanned)
			_, err = os.Lstat(f.FilePath)
			if moved != tc.moved || os.IsNotExist(err) != tc.moved {
				t.Fatalf("moved=%t, want %t; source: %v", moved, tc.moved, err)
			}
		})
	}
}

// A busy file is the account's own state. It stays, and the host-wide count of
// failures does not grow.
func TestQuarantineOfABusyFileIsARefusal(t *testing.T) {
	for name, rel := range map[string]string{
		"file":   "miner",
		"plugin": "wp-content/plugins/example/includes/index.php",
	} {
		t.Run(name, func(t *testing.T) {
			check, body := "backdoor_binary", "detected content"
			if name == "plugin" {
				check, body = "obfuscated_php", wholeFileShell
			}
			m := automaticMove(t, check, rel, body)
			f, err := os.Open(m.path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err = acquireQuarantineLease(f); err != nil {
				t.Skipf("no lease: %v", err)
			}
			defer releaseQuarantineLease(f)
			report := m.respond()
			if _, err := os.Lstat(m.path); err != nil {
				t.Fatalf("%v; %s", err, report)
			}
			if failedResponses(t, m.state) != 0 {
				t.Errorf("counted as a failure: %s", report)
			}
		})
	}
}

// The name is gone after the copy. The copy counts as the removed file only
// with the judged content.
func TestQuarantineComparesTheCopyOfAMissingFile(t *testing.T) {
	for _, move := range quarantineMoves {
		for _, mixed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/mixed %t", move.name, mixed), func(t *testing.T) {
				m := move.make(t)
				body, err := os.ReadFile(m.path)
				if err != nil {
					t.Fatal(err)
				}
				var writer *os.File
				if mixed {
					if writer, err = os.OpenFile(m.path, os.O_WRONLY, 0); err != nil {
						t.Fatal(err)
					}
					defer writer.Close()
				}
				elsewhere := filepath.Join(filepath.Dir(m.path), "elsewhere")
				prev := quarantineCopyByFD
				t.Cleanup(func() { quarantineCopyByFD = prev })
				quarantineCopyByFD = func(fd *os.File, dst string, meta []byte, size int64) error {
					if mixed {
						if _, err := writer.WriteAt([]byte("X"), 0); err != nil {
							return err
						}
					}
					return errors.Join(prev(fd, dst, meta, size), os.Rename(m.path, elsewhere))
				}
				report := m.respond()
				if _, err := os.Lstat(elsewhere); err != nil {
					t.Fatalf("%v; %s", err, report)
				}
				if !mixed {
					if _, kept := onlyQuarantineRecord(t); !bytes.Equal(kept, body) {
						t.Errorf("quarantine has %q, want %q", kept, body)
					}
					return
				}
				if copies, _ := filepath.Glob(filepath.Join(quarantineDir, "2*")); len(copies) != 0 {
					t.Errorf("copies left: %q; %s", copies, report)
				}
				if m.state != "" && failedResponses(t, m.state) != 0 {
					t.Errorf("counted as a failure: %s", report)
				}
			})
		}
	}
}

// bytesRead is what this process has read so far.
func bytesRead(t *testing.T) int64 {
	t.Helper()
	data, err := os.ReadFile("/proc/self/io")
	if err != nil {
		t.Skip(err)
	}
	var n int64
	if _, err := fmt.Sscanf(string(data), "rchar: %d", &n); err != nil {
		t.Skip(err)
	}
	return n
}

// The limit is used up, so no response reads the file.
func TestQuarantineReadsNothingAboveTheLimit(t *testing.T) {
	shell := []byte(confirmedShell)
	packed := []byte(generateHighEntropyPHP(8000))
	for _, tc := range []struct {
		name, check, details string
		head                 []byte
		respond              func(cfg *config.Config, f alert.Finding, head []byte, event *os.File, scanned os.FileInfo) *alert.Finding
	}{
		{"name", "backdoor_binary", "", []byte("x"), func(cfg *config.Config, f alert.Finding, _ []byte, _ *os.File, _ os.FileInfo) *alert.Finding {
			return onlyPause(AutoQuarantineFiles(cfg, []alert.Finding{f}))
		}},
		{"php", "obfuscated_php", "", []byte(criticalPHP), func(cfg *config.Config, f alert.Finding, _ []byte, _ *os.File, _ os.FileInfo) *alert.Finding {
			f.DetectLogic = ContentDetectionVersion()
			return onlyPause(AutoQuarantineFiles(cfg, []alert.Finding{f}))
		}},
		{"confirmed php", "webshell_content_realtime", "", shell, func(cfg *config.Config, f alert.Finding, head []byte, event *os.File, scanned os.FileInfo) *alert.Finding {
			_, _, paused := InlineQuarantineConfirmedPHPGatedIdentifiedFD(cfg, &f, f.FilePath, head, scanned, int(event.Fd()))
			return paused
		}},
		{"signature", "signature_match_realtime", "Category: dropper\nDescription: x\nMatched: goto", packed, func(cfg *config.Config, f alert.Finding, head []byte, _ *os.File, scanned os.FileInfo) *alert.Finding {
			_, _, paused := InlineQuarantineGatedIdentified(cfg, &f, f.FilePath, head, scanned)
			return paused
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "  max_file_actions_per_hour: 1\n")
			first := responseFile(t, homes, "bob", "first", []byte("detected content"))
			AutoQuarantineFiles(cfg, []alert.Finding{first})
			if _, err := os.Lstat(first.FilePath); !os.IsNotExist(err) {
				t.Fatalf("first file: %v", err)
			}
			f := responseFile(t, homes, "alice", "a.php", tc.head)
			f.Check, f.Details = tc.check, tc.details
			if err := os.Truncate(f.FilePath, contentFingerprintMaxBytes); err != nil {
				t.Fatal(err)
			}
			event, err := os.Open(f.FilePath)
			if err != nil {
				t.Fatal(err)
			}
			defer event.Close()
			scanned, err := event.Stat()
			if err != nil {
				t.Fatal(err)
			}
			before := bytesRead(t)
			paused := tc.respond(cfg, f, tc.head, event, scanned)
			read := bytesRead(t) - before
			if paused == nil || paused.Check != "auto_response_paused" {
				t.Fatalf("the limit is not used up: %+v", paused)
			}
			if read > contentFingerprintMaxBytes/2 {
				t.Errorf("read %d bytes", read)
			}
		})
	}
}

func onlyPause(findings []alert.Finding) *alert.Finding {
	if len(findings) != 1 {
		return nil
	}
	return &findings[0]
}

// The content is judged again after the admission, on the bytes that move.
func TestQuarantineJudgesTheBytesItMoves(t *testing.T) {
	for _, tc := range []struct{ name, check, details, body, repaired string }{
		{"php", "obfuscated_php", "", criticalPHP, "<?php echo 'site';\n"},
		{"signature", "signature_match_realtime", "Category: dropper\nDescription: x\nMatched: goto", generateHighEntropyPHP(8000), "<?php echo 'site';\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := automaticMove(t, tc.check, "a.php", tc.body)
			info, err := os.Stat(m.path)
			if err != nil {
				t.Fatal(err)
			}
			// The repair keeps the size and the time.
			repaired := tc.repaired + strings.Repeat(" ", len(tc.body)-len(tc.repaired))
			f := alert.Finding{Severity: alert.Critical, Check: tc.check, Details: tc.details, FilePath: m.path, Message: "x", DetectLogic: ContentDetectionVersion()}
			repair := false
			quarantineSteps[1].at(t, func() {
				if !repair {
					repair = true
					if err := errors.Join(os.WriteFile(m.path, []byte(repaired), 0o600), os.Chtimes(m.path, info.ModTime(), info.ModTime())); err != nil {
						t.Error(err)
					}
				}
			})
			cfg := &config.Config{StatePath: m.state}
			cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
			report := reported(AutoQuarantineFiles(cfg, []alert.Finding{f}))
			if got, err := os.ReadFile(m.path); !repair || err != nil || string(got) != repaired {
				t.Fatalf("repaired=%t, file %.40q, %v; %s", repair, got, err, report)
			}
			if failedResponses(t, m.state) != 0 {
				t.Error("counted as a failure")
			}
		})
	}
}

// A file that cannot fit is not read. A process that uses it is stopped first,
// and the report says so.
func TestManualQuarantineNeedsFreeSpace(t *testing.T) {
	prevFree := quarantineFreeSpace
	t.Cleanup(func() { quarantineFreeSpace = prevFree })
	for _, tc := range []struct {
		free  uint64
		moved bool
	}{{contentFingerprintMaxBytes - 1, false}, {contentFingerprintMaxBytes, true}} {
		for _, kill := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d free/kill %t", tc.free, kill), func(t *testing.T) {
				root, _ := redirectQuarantineForFullScan(t)
				path := filepath.Join(root, "alice", "public_html", "miner")
				writeQuarantineSource(t, path, "miner")
				if err := os.Truncate(path, contentFingerprintMaxBytes); err != nil {
					t.Fatal(err)
				}
				signalled := false
				prev := signalProcess
				t.Cleanup(func() { signalProcess = prev })
				signalProcess = func(context.Context, int, syscall.Signal, func() error) error { signalled = true; return nil }
				quarantineFreeSpace = func(string) (uint64, error) {
					if signalled != kill {
						t.Error("the space was checked before the signal")
					}
					return tc.free, nil
				}
				before := bytesRead(t)
				var result RemediationResult
				if kill {
					result = fixKillAndQuarantine(t.Context(), path, "PID: 4242")
				} else {
					result = fixQuarantine(path)
				}
				_, err := os.Lstat(path)
				if result.Success != tc.moved || os.IsNotExist(err) != tc.moved || signalled != kill {
					t.Fatalf("signalled=%t, source %v; %+v", signalled, err, result)
				}
				if tc.moved {
					return
				}
				if read := bytesRead(t) - before; read > contentFingerprintMaxBytes/2 {
					t.Errorf("read %d bytes", read)
				}
				if result.Refused || !strings.Contains(result.Error, "not enough free space") {
					t.Errorf("unclear report: %+v", result)
				}
				if kill && !strings.Contains(result.Action, "killed PID 4242") {
					t.Errorf("the signal is not reported: %+v", result)
				}
			})
		}
	}
}

func TestQuarantineFreeSpace(t *testing.T) {
	dir := t.TempDir()
	// procfs reports no size.
	if free, err := quarantineFreeSpace("/proc"); err != nil || free != math.MaxUint64 {
		t.Errorf("filesystem without a size: %d, %v", free, err)
	}
	if free, err := quarantineFreeSpace(filepath.Join(dir, "not", "there")); err != nil || free == 0 {
		t.Fatalf("free %d, %v", free, err)
	}
}

// An operator can move a file of any size, and only with its content.
func TestManualQuarantineOfAnySize(t *testing.T) {
	for _, size := range []int64{contentFingerprintMaxBytes - 1, contentFingerprintMaxBytes, contentFingerprintMaxBytes + 1} {
		for _, edit := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/edit %t", size, edit), func(t *testing.T) {
				root, _ := redirectQuarantineForFullScan(t)
				path := filepath.Join(root, "alice", "public_html", "miner")
				writeQuarantineSource(t, path, "miner")
				if err := os.Truncate(path, size); err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				quarantineSteps[3].at(t, func() {
					if edit {
						f, err := os.OpenFile(path, os.O_WRONLY, 0)
						if err != nil {
							t.Fatal(err)
						}
						_, err = f.WriteAt([]byte("X"), size-1)
						if err = errors.Join(err, f.Close(), os.Chtimes(path, info.ModTime(), info.ModTime())); err != nil {
							t.Error(err)
						}
						return
					}
					if err := os.Chmod(path, 0o640); err != nil {
						t.Error(err)
					}
				})
				result := fixQuarantine(path)
				if _, err := os.Lstat(path); result.Success == edit || os.IsNotExist(err) == edit {
					t.Fatalf("source %v; %+v", err, result)
				}
			})
		}
	}
}

// The lease is lost after the capture, and the file is written.
func TestQuarantineChecksThatTheLeaseHeld(t *testing.T) {
	for _, move := range quarantineMoves {
		t.Run(move.name, func(t *testing.T) {
			m := move.make(t)
			if !m.leased {
				t.Skip("this move takes no lease")
			}
			info, err := os.Stat(m.path)
			if err != nil {
				t.Fatal(err)
			}
			file, lost := handle(t, m.path), 0
			prev := quarantineBeforeCapturedUnlink
			t.Cleanup(func() { quarantineBeforeCapturedUnlink = prev })
			quarantineBeforeCapturedUnlink = func(string) error {
				lost = releaseLeasesOn(t, info)
				f, err := os.OpenFile(file, os.O_WRONLY|unix.O_NONBLOCK, 0)
				if err != nil {
					t.Error(err)
					return nil
				}
				_, err = f.WriteAt([]byte("X"), 0)
				if err = errors.Join(err, f.Close(), os.Chtimes(file, info.ModTime(), info.ModTime())); err != nil {
					t.Error(err)
				}
				return nil
			}
			report := m.respond()
			if lost != 1 {
				t.Fatalf("%d leases; %s", lost, report)
			}
			if got, err := os.ReadFile(m.path); err != nil || got[0] != 'X' {
				t.Fatalf("the written file: %v; %s", err, report)
			}
		})
	}
}

// releaseLeasesOn does what the kernel does when a lease runs out.
func releaseLeasesOn(t *testing.T, info os.FileInfo) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	released := 0
	for _, e := range entries {
		now, err := os.Stat("/proc/self/fd/" + e.Name())
		if err != nil || !os.SameFile(now, info) {
			continue
		}
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if held, err := unix.FcntlInt(uintptr(fd), unix.F_GETLEASE, 0); err != nil || held != unix.F_WRLCK {
			continue
		}
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_UNLCK); err != nil {
			t.Fatal(err)
		}
		released++
	}
	return released
}

// The record of the removal is withdrawn while the response runs.
func TestQuarantineOfAWrittenBackFileNeedsTheRemoval(t *testing.T) {
	for _, step := range quarantineSteps[1:3] {
		t.Run(step.name, func(t *testing.T) {
			var m quarantineMove
			for _, move := range quarantineMoves {
				if move.name == "removed file written back" {
					m = move.make(t)
				}
			}
			step.at(t, func() { ForgetRemovedFile(m.path) })
			report := m.respond()
			if _, err := os.Lstat(m.path); err != nil {
				t.Fatalf("%v; %s", err, report)
			}
			if failedResponses(t, m.state) != 0 {
				t.Errorf("counted as a failure: %s", report)
			}
		})
	}
}

func TestAnalyzedContentIsComparedAgain(t *testing.T) {
	const body = "<?php echo 'site';"
	for _, tc := range []struct {
		name   string
		same   bool
		change func(path string, info os.FileInfo) error
	}{
		{"nothing", true, func(string, os.FileInfo) error { return nil }},
		{"mode", true, func(path string, _ os.FileInfo) error { return os.Chmod(path, 0o640) }},
		{"content", false, func(path string, info os.FileInfo) error {
			return errors.Join(os.WriteFile(path, []byte("<?php echo 'edit';"), 0o600), os.Chtimes(path, info.ModTime(), info.ModTime()))
		}},
		{"other file", false, func(path string, _ os.FileInfo) error {
			return errors.Join(os.WriteFile(path+".new", []byte(body), 0o600), os.Rename(path+".new", path))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "a.php")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond) // past a coarse clock tick
			if err = tc.change(path, info); err != nil {
				t.Fatal(err)
			}
			now, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := stillAnalyzed(f, info, now, hashBytes([]byte(body))); got != tc.same {
				t.Errorf("same content %t, want %t", got, tc.same)
			}
		})
	}
}

// The same for a file that is cleaned and not moved.
func TestCleanOfAWrittenBackFileNeedsTheRemoval(t *testing.T) {
	const infected = "<?php\n\x00\x0b@include(base64_decode(\"ZXZpbA==\"));\necho 'ok';\n"
	for _, withdrawn := range []bool{false, true} {
		t.Run(fmt.Sprintf("withdrawn %t", withdrawn), func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "")
			withActionSink(t)
			path := responseFile(t, homes, "alice", "a.php", []byte(infected)).FilePath
			snapshot := actionlog.Stat(path)
			rememberRemovedFile(path, snapshot.Digest, snapshot.Size, "clean")
			f := restoredFinding(path)
			quarantineSteps[1].at(t, func() {
				if withdrawn {
					ForgetRemovedFile(path)
				}
			})
			report := reported(AutoQuarantineFiles(cfg, []alert.Finding{f}))
			if got, err := os.ReadFile(path); err != nil || (string(got) == infected) != withdrawn {
				t.Fatalf("file %q, %v; %s", got, err, report)
			}
		})
	}
}

// Another file at the name is not the detected one and uses no admission.
func TestConfirmedPHPDoesNotAdmitAnotherFile(t *testing.T) {
	m := confirmedMove(t, confirmedShell, len(confirmedShell))
	if err := errors.Join(os.Rename(m.path, m.path+".old"), os.WriteFile(m.path, []byte(confirmedShell), 0o600)); err != nil {
		t.Fatal(err)
	}
	report := m.respond()
	if _, err := os.Lstat(m.path); err != nil {
		t.Fatalf("%v; %s", err, report)
	}
	if _, err := os.Lstat(filepath.Join(m.state, fileResponseStateName)); !os.IsNotExist(err) {
		t.Errorf("an admission was used: %v; %s", err, report)
	}
}
