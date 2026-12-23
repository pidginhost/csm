package maillog

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestFileResumeRegrownBetweenPolls(t *testing.T) {
	startMailReaderAt(t, "old\n", func(t *testing.T, path string, w *os.File, q *Queue, out <-chan Line) {
		if err := os.Truncate(path, 0); err != nil {
			t.Fatal(err)
		}
		appendMailAndPoll(t, w, "replacement\n")
		expectMailLine(t, out, "replacement\n")
		settledEveryByte(t, q)
	})
}

func TestFileResumeRegrownBeforeFirstPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "mail")
		if err := os.WriteFile(path, []byte("old\n"), 0600); err != nil {
			t.Fatal(err)
		}
		r := NewFileReader(path, NewQueue())
		input, err := r.open()
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, []byte("replacement\n"), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		out := r.queue.channel()
		go r.loop(ctx, out, input)
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		expectMailLine(t, out, "replacement\n")
	})
}
