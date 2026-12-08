package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/pidginhost/csm/internal/control"
)

const webUIMFAUsage = `usage:
  csm webui mfa enroll <name> [--replace]  Enroll an authenticator app for admin token <name>
  csm webui mfa list                       List enrolled tokens and whether MFA is required
  csm webui mfa remove <name>              Remove the enrollment and log out its browser sessions`

// webUIMFATries is how many codes enroll accepts before it gives up and
// leaves the pending enrollment to expire.
const webUIMFATries = 3

type controlSender func(string, any) (json.RawMessage, error)

func runWebUI() {
	if len(os.Args) < 3 || os.Args[2] != "mfa" {
		fmt.Fprintln(os.Stderr, webUIMFAUsage)
		os.Exit(2)
	}
	os.Exit(runWebUIMFA(os.Args[3:], os.Stdin, os.Stdout, os.Stderr, sendControl))
}

// runWebUIMFA runs `csm webui mfa <args>`. It returns 0 on success, 1 when
// the daemon refused or failed, and 2 on a usage error.
func runWebUIMFA(args []string, in io.Reader, out, errOut io.Writer, send controlSender) int {
	if len(args) == 0 {
		fmt.Fprintln(errOut, webUIMFAUsage)
		return 2
	}
	rest := args[1:]
	switch args[0] {
	case "enroll", "remove":
		var names []string
		replace, positional := false, false
		for _, a := range rest {
			switch {
			case positional:
				names = append(names, a)
			case a == "--":
				positional = true
			case a == "--replace" && args[0] == "enroll":
				replace = true
			case strings.HasPrefix(a, "-"):
				fmt.Fprintln(errOut, webUIMFAUsage)
				return 2
			default:
				names = append(names, a)
			}
		}
		if len(names) == 1 {
			if args[0] == "remove" {
				return webUIMFARemove(names[0], out, errOut, send)
			}
			return webUIMFAEnroll(names[0], replace, in, out, errOut, send)
		}
	case "list":
		if len(rest) == 0 {
			return webUIMFAList(out, errOut, send)
		}
	}
	fmt.Fprintln(errOut, webUIMFAUsage)
	return 2
}

func webUIMFAEnroll(name string, replace bool, in io.Reader, out, errOut io.Writer, send controlSender) int {
	raw, err := send(control.CmdWebUIMFABegin, control.WebUIMFABeginArgs{Name: name, Replace: replace})
	if err != nil {
		fmt.Fprintf(errOut, "csm webui mfa enroll: %v\n", err)
		return 1
	}
	var begin control.WebUIMFABeginResult
	if err = json.Unmarshal(raw, &begin); err != nil {
		fmt.Fprintf(errOut, "csm webui mfa enroll: unexpected daemon reply: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "Add this account to your authenticator app.\n\n")
	fmt.Fprintf(out, "URI:    %s\n", begin.URI)
	fmt.Fprintf(out, "Secret: %s\n\n", groupFours(begin.Secret))
	fmt.Fprintf(out, "To show the URI as a QR code, run qrencode -t ansiutf8, paste the URI and press Ctrl-D.\nDo not pass the URI as an argument: it would land in shell history and the process list.\n\n")

	lines := bufio.NewScanner(in)
	for try := 1; try <= webUIMFATries; try++ {
		fmt.Fprintf(out, "Code from the app: ")
		if !lines.Scan() {
			fmt.Fprintln(errOut, "\ncsm webui mfa enroll: no code entered; the pending enrollment expires on its own")
			return 1
		}
		code := strings.Join(strings.Fields(lines.Text()), "")
		raw, err = send(control.CmdWebUIMFAConfirm, control.WebUIMFAConfirmArgs{ID: begin.ID, Code: code})
		if err == nil {
			var res control.WebUIMFAConfirmResult
			if err = json.Unmarshal(raw, &res); err != nil {
				fmt.Fprintf(errOut, "csm webui mfa enroll: unexpected daemon reply: %v\n", err)
				return 1
			}
			fmt.Fprintf(out, "Enrolled %q; logged out %d browser session(s).\n", res.Name, res.SessionsRevoked)
			return 0
		}
		fmt.Fprintf(errOut, "csm webui mfa enroll: %v\n", err)
		if !isDaemonError(err, control.WebUIMFAErrBadCode) {
			return 1
		}
	}
	fmt.Fprintf(errOut, "csm webui mfa enroll: %d wrong codes; the pending enrollment expires on its own\n", webUIMFATries)
	return 1
}

func webUIMFAList(out, errOut io.Writer, send controlSender) int {
	raw, err := send(control.CmdWebUIMFAList, nil)
	if err != nil {
		fmt.Fprintf(errOut, "csm webui mfa list: %v\n", err)
		return 1
	}
	var res control.WebUIMFAListResult
	if err = json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(errOut, "csm webui mfa list: unexpected daemon reply: %v\n", err)
		return 1
	}
	if res.LoadError != "" {
		fmt.Fprintf(errOut, "warning: MFA state could not be loaded (%s); admin logins are refused until it is fixed\n", res.LoadError)
	}
	switch {
	case res.LoadError != "":
		// The enrollments are unknown, so there is no table to print.
	case len(res.Enrolled) == 0:
		fmt.Fprintln(out, "No tokens enrolled.")
	default:
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tENROLLED")
		for _, e := range res.Enrolled {
			when := e.EnrolledAt.UTC().Format(time.RFC3339)
			if e.Unusable {
				when = "unusable: remove and enroll again"
			}
			fmt.Fprintf(tw, "%s\t%s\n", e.Name, when)
		}
		_ = tw.Flush()
	}
	state := "off"
	if res.RequireMFA {
		state = "on"
	}
	fmt.Fprintf(out, "require_mfa: %s\n", state)
	return 0
}

func webUIMFARemove(name string, out, errOut io.Writer, send controlSender) int {
	raw, err := send(control.CmdWebUIMFARemove, control.WebUIMFARemoveArgs{Name: name})
	if err != nil {
		fmt.Fprintf(errOut, "csm webui mfa remove: %v\n", err)
		return 1
	}
	var res control.WebUIMFARemoveResult
	if err = json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(errOut, "csm webui mfa remove: unexpected daemon reply: %v\n", err)
		return 1
	}
	if !res.Removed {
		fmt.Fprintf(out, "%q has no MFA enrollment; nothing removed.\n", name)
		return 0
	}
	fmt.Fprintf(out, "Removed MFA for %q; logged out %d browser session(s).\n", name, res.SessionsRevoked)
	return 0
}

// isDaemonError reports whether err is the daemon's reply text, which
// sendControl prefixes with "daemon: ".
func isDaemonError(err error, text string) bool {
	return err.Error() == "daemon: "+text
}

func groupFours(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String()
}
