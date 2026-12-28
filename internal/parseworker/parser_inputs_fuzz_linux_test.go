package parseworker

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	emime "github.com/pidginhost/csm/internal/mime"
	"github.com/pidginhost/csm/internal/workerproc"
	"github.com/pidginhost/csm/internal/zipdir"
)

func fuzzFile(t *testing.T, name string, data []byte) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func fuzzZip(f *testing.F, names ...string) []byte {
	f.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			f.Fatal(err)
		}
		if strings.HasSuffix(name, "/") {
			continue
		}
		if _, err := w.Write([]byte("content")); err != nil {
			f.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		f.Fatal(err)
	}
	return buf.Bytes()
}

// The daemon kills a worker whose reply it refuses, so no zip and no message
// may make an honest worker send one.
func FuzzListZip(f *testing.F) {
	valid := fuzzZip(f, "a.php", "dir/", "../\xff\n")
	f.Add(valid, uint64(1<<20))
	f.Add(valid, uint64(zipdir.HeaderLen))
	f.Add(valid[:len(valid)-9], uint64(1<<20))
	f.Add(bytes.Replace(valid, []byte("a.php"), []byte("a\x00php"), 2), uint64(1<<20))
	f.Add([]byte{}, uint64(0))
	f.Fuzz(func(t *testing.T, data []byte, budget uint64) {
		payload, err := json.Marshal(ListZipArgs{MaxDirBytes: budget})
		if err != nil {
			t.Fatal(err)
		}
		reply, fds := listZip(context.Background(), workerproc.Frame{Op: OpListZip, Payload: payload}, []*os.File{fuzzFile(t, "in.zip", data)})
		defer func() {
			for _, fd := range fds {
				_ = fd.Close()
			}
		}()
		var res ListZipResult
		if reply.Error != "" || json.Unmarshal(reply.Payload, &res) != nil {
			t.Fatalf("reply %+v", reply)
		}
		if res.Incomplete != "" {
			if len(fds) != 0 || res.Entries != 0 || len(res.Incomplete) > maxIncomplete {
				t.Fatalf("incomplete result %+v with %d descriptors", res, len(fds))
			}
			return
		}
		if _, err := checkListing(context.Background(), fds, int64(len(data)), budget, res.Entries); err != nil {
			t.Fatalf("the daemon refuses the listing: %v", err)
		}
	})
}

// fuzzWorker is a worker process without the process.
type fuzzWorker struct {
	conn, peer *net.UnixConn
	kill       sync.Once
	done       chan struct{}
}

func (w *fuzzWorker) Conn() *net.UnixConn   { return w.conn }
func (w *fuzzWorker) Done() <-chan struct{} { return w.done }
func (w *fuzzWorker) PID() int              { return 1 }
func (w *fuzzWorker) Retire() bool          { return false }
func (w *fuzzWorker) Kill() error {
	w.kill.Do(func() { _ = w.peer.Close() })
	return nil
}

// fuzzLister is a lister whose worker answers with handler.
func fuzzLister(t *testing.T, handler workerproc.Handler) *Lister {
	t.Helper()
	l, err := NewLister(ListerConfig{Launch: func(context.Context) (workerproc.Process, error) {
		w := &fuzzWorker{done: make(chan struct{})}
		w.conn, w.peer = connPair(t)
		go func() {
			defer close(w.done)
			_ = workerproc.Serve(context.Background(), w.peer, Limits, handler)
		}()
		return w, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func FuzzListZipReply(f *testing.F) {
	f.Add([]byte(`{"entries":2}`), listingOf("a.php", "b"))
	f.Add([]byte(`{"entries":3}`), listingOf("a.php", "b"))
	f.Add([]byte(`{"entries":1}`), append(listingOf("a"), 0, 0, 9, 'x'))
	f.Add([]byte(`{"entries":0,"incomplete":"invalid zip central directory"}`), []byte{})
	f.Add([]byte(`{"entries":0,"path":"/etc"}`), []byte{})
	f.Add([]byte(`null`), []byte{})
	f.Fuzz(func(t *testing.T, payload, listing []byte) {
		if !json.Valid(payload) {
			return // No frame can carry it.
		}
		l := fuzzLister(t, func(context.Context, workerproc.Frame, []*os.File) (workerproc.Frame, []*os.File) {
			var fds []*os.File
			if !bytes.Contains(payload, []byte("incomplete")) {
				fds = append(fds, memfdWith(listing))
			}
			return workerproc.Frame{Payload: payload}, fds
		})
		defer func() { _ = l.Stop() }()
		const zipSize, budget = 256, 4 * zipdir.HeaderLen
		var seen bytes.Buffer
		visits := 0
		err := l.ListZip(context.Background(), fuzzFile(t, "in.zip", nil), zipSize, budget, func(name string, dir bool) error {
			visits++
			return writeEntry(&seen, name, dir)
		})
		if err != nil {
			if visits != 0 {
				t.Fatalf("%d entries of a refused listing: %v", visits, err)
			}
			return
		}
		if !bytes.Equal(seen.Bytes(), listing) || len(listing) > zipSize || visits*zipdir.HeaderLen > budget {
			t.Fatalf("listing %x gave %d entries %x", listing, visits, seen.Bytes())
		}
	})
}

func FuzzExtractMessage(f *testing.F) {
	const id = "1Test0-0000000ABCd-1X2Y"
	header := func(lines ...string) string {
		text := id + "-H\ncpuser 1000 1000\n<a@site.example>\n1777409000 0\n-received_protocol esmtp\n1\nb@site.example\n\n"
		for _, line := range lines {
			text += eximHeaderLine(' ', line)
		}
		return text
	}
	mixed := header("From: a@site.example", "To: b@site.example", "Subject: =?utf-8?q?a=0Ab?=", "MIME-Version: 1.0", "Content-Type: multipart/mixed; boundary=b")
	part := func(params string, data []byte) string {
		return "--b\r\nContent-Type: application/octet-stream; " + params + "\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
			base64.StdEncoding.EncodeToString(data) + "\r\n"
	}
	body := id + "-D\n" + part("name=a.php", []byte("one")) + part("name*=utf-8''..%2F%01%0Ab", []byte("two")) +
		part("name=c.zip", fuzzZip(f, "d.php", "../\xff\x01")) + "--b--\r\n"
	f.Add(mixed, body)
	f.Add(mixed, body[:len(body)/2])
	f.Add(header("Content-Type: text/\xff; name=\"\xff\""), id+"-D\nhello")
	f.Add(mixed[:60], "")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, header, body string) {
		reply, fds := extractMessage(extractRequest(t), []*os.File{fuzzFile(t, "in-H", []byte(header)), fuzzFile(t, "in-D", []byte(body))})
		defer func() {
			for _, fd := range fds {
				_ = fd.Close()
			}
		}()
		if reply.Error != "" || len(reply.Payload) > WorkerLimits.MaxFrameBytes/2 {
			t.Fatalf("error %q, payload of %d bytes", reply.Error, len(reply.Payload))
		}
		var res ExtractResult
		if err := checkExtract(reply.Payload, fds, emime.DefaultLimits(), &res); err != nil {
			t.Fatalf("the daemon refuses %s: %v", reply.Payload, err)
		}
	})
}
