package daemon

import (
	"encoding/json"
	"fmt"

	"github.com/pidginhost/csm/internal/control"
)

// handleFirewallActions lists the journaled changes without a settled
// outcome. They hold back only a new change of the same target.
func (c *ControlListener) handleFirewallActions(json.RawMessage) (any, error) {
	open, err := c.d.fwJournal.open()
	if err != nil {
		return nil, err
	}
	if len(open) == 0 {
		return control.FirewallListResult{Lines: []string{"No firewall actions are waiting for an outcome."}}, nil
	}
	var lines []string
	for _, a := range open {
		lines = append(lines,
			fmt.Sprintf("%s  %s  %s %s", a.UpdatedAt.Format("2006-01-02 15:04:05"), a.Phase, a.Request.Operation, a.Request.Target),
			fmt.Sprintf("    id %s  actor %s  source %s", a.Request.ID, a.Request.Actor, a.Request.Source))
		if a.Request.Reason != "" {
			lines = append(lines, "    reason "+a.Request.Reason)
		}
		if a.Detail != "" {
			lines = append(lines, "    detail "+a.Detail)
		}
	}
	return control.FirewallListResult{Lines: append(lines, "CSM checks these every ten minutes. csm firewall restart settles them now.")}, nil
}
