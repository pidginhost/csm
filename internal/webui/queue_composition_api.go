package webui

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/pidginhost/csm/internal/mailfwd/intel"
	"github.com/pidginhost/csm/internal/platform"
)

// selectQueueReporter picks the queue-composition source for the host. Only
// cPanel/exim is wired; other platforms get the empty reporter.
func selectQueueReporter() intel.QueueReporter {
	if cpanelMailBackend(platform.Detect()) {
		return intel.NewEximQueueSource()
	}
	return intel.EmptyQueueReporter{}
}

// selectQueueFlusher picks the backscatter-flush executor for the host. Only
// cPanel/exim is wired; other platforms expose the route as unavailable.
func selectQueueFlusher() intel.QueueFlusher {
	if cpanelMailBackend(platform.Detect()) {
		return intel.NewEximQueueFlusher()
	}
	return nil
}

// apiEmailFlushBackscatter handles POST /api/v1/email/queue/flush-backscatter.
// It removes only frozen null-sender messages -- undeliverable bounce
// backscatter -- from the exim queue. Mutating, so it runs under auth + CSRF
// and is audit-logged.
func (s *Server) apiEmailFlushBackscatter(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.queueFlusher == nil {
		writeJSONError(w, "Mail queue flush not available on this host", http.StatusServiceUnavailable)
		return
	}

	res, err := s.queueFlusher.FlushBackscatter()

	// The attempt must be recorded even when the verification read fails and
	// cannot confirm a removal. A target can also leave through concurrent
	// delivery, so the audit records observed queue state without attributing
	// every disappearance to the removal command.
	targeted := res.Targeted
	if targeted > 0 {
		s.auditLog(r, "email_flush_backscatter", "mail-queue",
			fmt.Sprintf("removal requested for %d frozen null-sender message(s); %d confirmed no longer queued afterward",
				targeted, res.Removed))
	}

	if err != nil {
		message := fmt.Sprintf("Failed to flush backscatter: %v", err)
		if targeted > 0 {
			message = fmt.Sprintf("Flush incomplete: %d of %d targeted message(s) confirmed no longer queued: %v",
				res.Removed, targeted, err)
		}
		writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
			"error": message, "removed": res.Removed, "unconfirmed": errors.Is(err, intel.ErrRemovalUnconfirmed),
		})
		return
	}
	writeOK(w, map[string]interface{}{"removed": res.Removed})
}

// apiEmailQueueComposition handles GET /api/v1/email/queue-composition and
// returns the makeup of the exim queue: real mail vs null-sender bounce
// backscatter, frozen count, oldest age, and the most-stuck recipients.
func (s *Server) apiEmailQueueComposition(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if s.queueReporter == nil {
		writeJSON(w, intel.QueueComposition{TopRecipients: []intel.RecipientCount{}})
		return
	}

	comp, err := s.queueReporter.Composition()
	if err != nil {
		writeJSONError(w, "Failed to read mail queue", http.StatusInternalServerError)
		return
	}
	writeJSON(w, comp)
}
