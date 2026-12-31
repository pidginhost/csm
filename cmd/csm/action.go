package main

import (
	"fmt"
	"os"

	"github.com/pidginhost/csm/internal/control"
)

// runAction reads or undoes one recorded action through the daemon.
// `csm action show <id>` prints, as JSON, an admission candidate with its
// attempts or a firewall change. `csm action undo <id>` undoes a firewall
// change.
func runAction() {
	if len(os.Args) != 4 || os.Args[2] != "show" && os.Args[2] != "undo" {
		fmt.Fprintln(os.Stderr, "usage: csm action show <id>\n       csm action undo <id>\nFind IDs with csm actions.")
		os.Exit(1)
	}
	if os.Args[2] == "undo" {
		printFirewallAck(control.CmdActionUndo, control.ActionUndoArgs{ID: os.Args[3]})
		return
	}
	raw, err := sendControl(control.CmdActionShow, control.ActionShowArgs{ID: os.Args[3]})
	if err != nil {
		fmt.Fprintf(os.Stderr, "action show: %v\n", err)
		os.Exit(1)
	}
	printJSON(raw)
}
