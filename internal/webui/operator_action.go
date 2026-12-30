package webui

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/firewall"
)

func (s *Server) beginOperatorAction() *blockop.Action {
	return blockop.Begin(s.blocker, s.incidentCorrelator)
}

// writeOperatorActionError maps a refused block or unblock to its status.
// failed introduces what the firewall itself said.
func writeOperatorActionError(w http.ResponseWriter, failed string, err error) {
	var invalid *blockop.InvalidRequestError
	switch {
	case errors.As(err, &invalid):
		writeJSONError(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, blockop.ErrUnavailable):
		writeJSONError(w, "Firewall engine not available", http.StatusServiceUnavailable)
	case errors.Is(err, firewall.ErrPermanentBlock), errors.Is(err, firewall.ErrLongerBlock):
		writeJSONError(w, fmt.Sprintf("%s: %v", failed, err), http.StatusConflict)
	default:
		writeJSONError(w, fmt.Sprintf("%s: %v", failed, err), http.StatusInternalServerError)
	}
}

func operatorActionReply(res blockop.Result) map[string]interface{} {
	reply := map[string]interface{}{"ip": res.IP}
	if warnings := res.Warnings(); len(warnings) > 0 {
		reply["warning"] = strings.Join(warnings, "; ")
	}
	return reply
}

func logRecordFailures(res blockop.Result) {
	for _, err := range res.Failures {
		log.Printf("webui: %v", err)
	}
}
