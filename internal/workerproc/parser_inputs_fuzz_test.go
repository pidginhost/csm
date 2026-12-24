package workerproc

import (
	"bytes"
	"context"
	"encoding/binary"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func FuzzReadFrame(f *testing.F) {
	frame := func(body string) []byte { return withHeader([]byte(body)) }
	f.Add(frame(`{"payload":{"a":[1,2]}}`))
	f.Add(frame(`{"op":"x","error":"<&>"}{`))
	f.Add(append(frame(`{"error":"e"}`), "next"...))
	f.Add([]byte{0, 0, 0, 9, '{'})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, '{', '}'})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		const limit = 512
		r := bytes.NewReader(data)
		got, err := ReadFrame(r, limit)
		if err != nil {
			if !reflect.DeepEqual(got, Frame{}) {
				t.Fatalf("frame %+v with error %v", got, err)
			}
			return
		}
		size := len(data) - r.Len()
		if size-4 > limit || uint32(size-4) != binary.BigEndian.Uint32(data) {
			t.Fatalf("read %d bytes of %x", size, data)
		}
		// Writing may grow the text, as invalid UTF-8 is replaced.
		var first, second bytes.Buffer
		if err = WriteFrame(&first, got, 1<<20); err != nil {
			t.Fatal(err)
		}
		again, err := ReadFrame(bytes.NewReader(first.Bytes()), 1<<20)
		if err != nil || again.Op != got.Op || again.Error != got.Error {
			t.Fatalf("%+v came back as %+v: %v", got, again, err)
		}
		if err := WriteFrame(&second, again, 1<<20); err != nil || !bytes.Equal(first.Bytes(), second.Bytes()) {
			t.Fatalf("%q was written again as %q: %v", first.Bytes(), second.Bytes(), err)
		}
	})
}

func FuzzHelloReply(f *testing.F) {
	f.Add([]byte(`{"payload":{"protocol":3}}`), 3)
	f.Add([]byte(`{"payload":{"protocol":3},"op":"hello"}`), 4)
	f.Add([]byte(`{"payload":{"protocol":3},"error":"no"}`), 0)
	f.Add([]byte(`{"payload":null}`), -1)
	f.Add([]byte(`{}`), 1)
	f.Add([]byte{}, 1)
	f.Fuzz(func(t *testing.T, body []byte, protocol int) {
		if len(body) > helloLimits.MaxFrameBytes {
			return
		}
		shake := func(body []byte, protocol int) error {
			conn, peer := socketPair(t)
			if _, err := peer.Write(withHeader(body)); err != nil {
				t.Fatal(err)
			}
			if err := peer.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			err := Handshake(context.Background(), conn, helloLimits, protocol)
			_, _ = conn.Close(), peer.Close()
			return err
		}
		// One reply names one protocol, so it cannot satisfy two.
		if shake(body, 3) == nil && shake(body, 4) == nil {
			t.Fatalf("%q accepted for two protocols", body)
		}
		honest, err := marshalBody(HelloReply(protocol), helloLimits.MaxFrameBytes)
		if err != nil {
			t.Fatal(err)
		}
		if err := shake(honest, protocol); err != nil {
			t.Fatalf("honest reply refused: %v", err)
		}
	})
}

func FuzzWorkerOutput(f *testing.F) {
	f.Add([]byte("one\ntwo"), uint16(0))
	f.Add([]byte("\x1b[31mred\r\n"), uint16(300))
	f.Add(bytes.Repeat([]byte{0}, 600), uint16(200))
	f.Add([]byte("\n"), uint16(0xffff))
	f.Add([]byte{}, uint16(0))
	f.Fuzz(func(t *testing.T, chunk []byte, repeat uint16) {
		if len(chunk) > 4096 {
			return
		}
		const unit = "csm-parse-worker-mail0-1"
		input := bytes.NewReader(bytes.Repeat(chunk, min(int(repeat), (1<<20)/(len(chunk)+1))+1))
		var c logCapture
		logWorkerOutput(input, unit, c.logf)
		if input.Len() != 0 {
			t.Fatalf("%d bytes left unread", input.Len())
		}
		total, lines := 0, c.all()
		for i, line := range lines {
			if i == len(lines)-1 && line == unit+": further output dropped" {
				break
			}
			raw, err := strconv.Unquote(strings.TrimPrefix(line, unit+": "))
			if err != nil || raw == "" || len(raw) > maxWorkerLogLine || strings.ContainsAny(line, "\n\r\x1b") {
				t.Fatalf("entry %q: %v", line, err)
			}
			total += len(line) + 1
			if i >= maxWorkerLogLines || total > maxWorkerLogBytes {
				t.Fatalf("entry %d after %d bytes", i, total)
			}
		}
	})
}
