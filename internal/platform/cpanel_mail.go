package platform

import "strings"

// CPanelLoginSeparators can stand in for @ in a cPanel mailbox login.
const CPanelLoginSeparators = "+%"

// CPanelLoginMailbox returns the address behind a cPanel login. Other mail
// servers can have unrelated accounts with these literal names.
func CPanelLoginMailbox(name string) string {
	if !strings.Contains(name, "@") {
		if i := strings.LastIndexAny(name, CPanelLoginSeparators); i > 0 && strings.Contains(name[i+1:], ".") {
			return name[:i] + "@" + name[i+1:]
		}
	}
	return name
}
