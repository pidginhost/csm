package webui

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// slowBody reports when the handler starts to read and then waits for the
// test to supply the bytes, like a client that sends its body slowly.
type slowBody struct {
	reading chan struct{}
	*io.PipeReader
}

func (b *slowBody) Read(p []byte) (int, error) {
	select {
	case b.reading <- struct{}{}:
	default:
	}
	return b.PipeReader.Read(p)
}

// Operator actions run one at a time, but one waiting for its request body
// must not hold up the others.
func TestSlowRequestBodyDoesNotHoldOperatorActions(t *testing.T) {
	const one = `{"ip":"203.0.113.7"}`
	for name, tc := range map[string]struct {
		handler func(*Server) http.HandlerFunc
		body    string
	}{
		"block":           {func(s *Server) http.HandlerFunc { return s.apiBlockIP }, one},
		"unblock":         {func(s *Server) http.HandlerFunc { return s.apiUnblockIP }, one},
		"unblock bulk":    {func(s *Server) http.HandlerFunc { return s.apiUnblockBulk }, `{"ips":["203.0.113.7"]}`},
		"allow":           {func(s *Server) http.HandlerFunc { return s.apiFirewallAllowIP }, one},
		"remove allow":    {func(s *Server) http.HandlerFunc { return s.apiFirewallRemoveAllow }, one},
		"unwhitelist":     {func(s *Server) http.HandlerFunc { return s.apiThreatUnwhitelistIP }, one},
		"threat block":    {func(s *Server) http.HandlerFunc { return s.apiThreatBlockIP }, one},
		"permanent block": {func(s *Server) http.HandlerFunc { return s.apiThreatBlockIPPermanent }, one},
		"bulk action":     {func(s *Server) http.HandlerFunc { return s.apiThreatBulkAction }, `{"ips":["203.0.113.7"],"action":"block"}`},
		"undo":            {func(s *Server) http.HandlerFunc { return s.apiUndoRun }, `{}`},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := threatTestServer(t)
			pr, pw := io.Pipe()
			body := &slowBody{reading: make(chan struct{}, 1), PipeReader: pr}
			req := bearerRequest("POST", "/", nil)
			req.Body = body
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); tc.handler(s)(w, req) }()
			<-body.reading

			free := s.threatActionMu.TryLock()
			if !free {
				t.Error("other operator actions wait for this request body")
			}
			if _, err := fmt.Fprint(pw, tc.body); err != nil {
				t.Fatal(err)
			}
			_ = pw.Close()
			if free {
				select {
				case <-done:
					t.Errorf("ran while another action held the lock: %d %s", w.Code, w.Body.String())
				case <-time.After(50 * time.Millisecond):
				}
				s.threatActionMu.Unlock()
			}
			<-done
		})
	}
}
