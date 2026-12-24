package maillog

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func FuzzMailLogResume(f *testing.F) {
	f.Add([]byte("one\ntwo\n"), int64(4))
	f.Add([]byte("one\ntwo\n"), int64(5))
	f.Add([]byte("one\ntwo\n"), int64(8))
	f.Add([]byte("one\n"), int64(500))
	f.Add([]byte("one\n"), int64(-1))
	f.Add([]byte{}, int64(0))
	f.Fuzz(func(t *testing.T, log []byte, offset int64) {
		path := filepath.Join(t.TempDir(), "maillog")
		if err := os.WriteFile(path, log, 0o600); err != nil {
			t.Fatal(err)
		}
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		in, err := newMailFileInput(file, offset, io.SeekStart)
		if err != nil {
			if in != nil || !errors.Is(file.Close(), os.ErrClosed) {
				t.Fatalf("offset %d left the log open: %v", offset, err)
			}
			return
		}
		defer file.Close()
		size := int64(len(log))
		if in.offset > size || (offset <= size && in.offset != offset) {
			t.Fatalf("offset %d of %d bytes resumes at %d", offset, size, in.offset)
		}
		rest, err := io.ReadAll(in.reader)
		if err != nil || !bytes.Equal(rest, log[in.offset:]) {
			t.Fatalf("resumed at %d with %q, error %v", in.offset, rest, err)
		}
		// The tail of a line must not pass as a record of its own.
		if whole := in.offset == 0 || log[in.offset-1] == '\n'; in.unframed == whole {
			t.Fatalf("offset %d of %q: unframed %v", in.offset, log, in.unframed)
		}
	})
}
