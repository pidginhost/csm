package emailav

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// clamdResolveInterval spaces the searches for a clamd that does not answer,
// so an outage does not probe every known location for every message.
const clamdResolveInterval = 30 * time.Second

// ClamdScanner scans files via the clamd Unix socket using INSTREAM.
type ClamdScanner struct {
	find func() string // nil when the path is fixed

	mu          sync.Mutex
	socketPath  string
	nextResolve time.Time
}

// NewClamdScanner creates a ClamdScanner that connects to clamd at the given socket path.
func NewClamdScanner(socketPath string) *ClamdScanner {
	return &ClamdScanner{socketPath: socketPath}
}

// NewDiscoveringClamdScanner creates a ClamdScanner on the socket find names,
// or on the configured one when find returns "". It asks again while its
// socket does not answer: clamd can start after CSM, on another path. find
// must return only a socket that is trusted and answers.
func NewDiscoveringClamdScanner(configured string, find func() string) *ClamdScanner {
	path := find()
	if path == "" {
		path = configured
	}
	return &ClamdScanner{find: find, socketPath: path}
}

func (s *ClamdScanner) Name() string { return "clamav" }

// Available checks if clamd is reachable by attempting a connection.
func (s *ClamdScanner) Available() bool {
	_, available := s.SocketStatus()
	return available
}

// SocketStatus pairs the result with the path actually probed. Another
// caller can switch sockets while a dial or discovery is in progress.
func (s *ClamdScanner) SocketStatus() (string, bool) {
	path := s.path()
	if clamdAccepts(path) {
		return path, true
	}
	found := s.findAgain()
	current := s.path()
	return current, (found || current != path) && clamdAccepts(current)
}

// Socket is the socket the scanner sends mail to.
func (s *ClamdScanner) Socket() string { return s.path() }

func clamdAccepts(path string) bool {
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (s *ClamdScanner) path() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.socketPath
}

// findAgain looks for a socket again and reports whether it found one.
// Otherwise the current path stays: the configured one may be open to other
// accounts. The lock is not held meanwhile, so other scans never wait for a
// slow probe.
func (s *ClamdScanner) findAgain() bool {
	s.mu.Lock()
	due := s.find != nil && !time.Now().Before(s.nextResolve)
	if due {
		s.nextResolve = time.Now().Add(clamdResolveInterval)
	}
	s.mu.Unlock()
	if !due {
		return false
	}
	path := s.find()
	if path == "" {
		return false
	}
	s.mu.Lock()
	s.socketPath = path
	s.mu.Unlock()
	return true
}

// Scan streams the part to clamd via INSTREAM and returns the verdict.
func (s *ClamdScanner) Scan(part Part) (Verdict, error) {
	if part.Size <= 0 {
		return Verdict{}, fmt.Errorf("invalid part size: %d", part.Size)
	}
	f := io.NewSectionReader(part.File, 0, part.Size)
	conn, err := net.DialTimeout("unix", s.path(), 5*time.Second)
	if err != nil {
		return Verdict{}, fmt.Errorf("connecting to clamd: %w", err)
	}
	defer func() { _ = conn.Close() }()

	err = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err != nil {
		return Verdict{}, fmt.Errorf("setting deadline: %w", err)
	}

	// Send INSTREAM command
	_, err = conn.Write([]byte("nINSTREAM\n"))
	if err != nil {
		return Verdict{}, fmt.Errorf("sending INSTREAM: %w", err)
	}

	// Stream file content in chunks
	buf := make([]byte, 8192)
	lenBuf := make([]byte, 4)
	var sent int64
	for {
		n, readErr := f.Read(buf)
		sent += int64(n)
		if n > 0 {
			// #nosec G115 -- n is bounded by len(buf)=8192; fits in uint32.
			binary.BigEndian.PutUint32(lenBuf, uint32(n))
			_, err = conn.Write(lenBuf)
			if err != nil {
				return Verdict{}, fmt.Errorf("sending chunk length: %w", err)
			}
			_, err = conn.Write(buf[:n])
			if err != nil {
				return Verdict{}, fmt.Errorf("sending chunk data: %w", err)
			}
		}
		if readErr == io.EOF {
			if sent != part.Size {
				return Verdict{}, fmt.Errorf("reading part: got %d of %d bytes: %w", sent, part.Size, io.ErrUnexpectedEOF)
			}
			break
		}
		if readErr != nil {
			return Verdict{}, fmt.Errorf("reading file: %w", readErr)
		}
	}

	// Send terminator (4 zero bytes)
	binary.BigEndian.PutUint32(lenBuf, 0)
	_, err = conn.Write(lenBuf)
	if err != nil {
		return Verdict{}, fmt.Errorf("sending terminator: %w", err)
	}

	// Read response
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil && err != io.EOF {
		return Verdict{}, fmt.Errorf("reading response: %w", err)
	}

	return parseClamdResponse(string(resp[:n]))
}

// parseClamdResponse parses a clamd INSTREAM response line.
// "stream: OK\n" → clean
// "stream: Win.Trojan.Agent-123 FOUND\n" → infected
func parseClamdResponse(resp string) (Verdict, error) {
	resp = strings.TrimSpace(resp)
	if strings.HasSuffix(resp, "OK") {
		return Verdict{Infected: false}, nil
	}
	if strings.HasSuffix(resp, "FOUND") {
		// Extract signature: "stream: <sig> FOUND"
		resp = strings.TrimPrefix(resp, "stream: ")
		sig := strings.TrimSuffix(resp, " FOUND")
		return Verdict{
			Infected:  true,
			Signature: sig,
			Severity:  "critical",
		}, nil
	}
	return Verdict{}, fmt.Errorf("unexpected clamd response: %q", resp)
}
