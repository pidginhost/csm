package mysqlclient

import (
	"net"
	"net/netip"
	"strings"
)

// DatabaseHostNames returns a stable name for the configured endpoint, then
// spellings under which earlier scans may have recorded it. Follow the same
// socket and port selection as the connection. DNS answers can change or be
// shared by different sites, so never use them to combine inventories.
func DatabaseHostNames(host string) []string {
	socket := defaultUnixSocket()
	network, addr := (Creds{Host: host, Socket: socket}).networkAddr()
	if network == "unix" {
		// In a path containing a symlink, ".." need not mean the lexical
		// parent. Only repeated separators and "." are unambiguous.
		var cleaned strings.Builder
		for part := range strings.SplitSeq(addr, "/") {
			if part != "" && part != "." {
				cleaned.WriteByte('/')
				cleaned.WriteString(part)
			}
		}
		path := cleaned.String()
		if path == "" {
			return []string{host}
		}
		names := []string{"localhost:" + path, host, path, "unix:" + path, "localhost:3306:" + path}
		if path == socket {
			names = append([]string{"localhost", host, "localhost:3306", "LOCALHOST", "LOCALHOST:3306", ""}, names...)
		}
		return names
	}

	name, port, err := net.SplitHostPort(addr)
	if err != nil {
		return []string{host}
	}
	// Some CMSs pass a bracketed localhost to request TCP. Without
	// brackets the same host and port would select the local socket.
	if strings.EqualFold(name, "localhost") {
		return []string{"[localhost]:" + port, host, "[LOCALHOST]:" + port}
	}
	var forms []string
	if ip, err := netip.ParseAddr(name); err == nil {
		ip = ip.Unmap()
		forms = []string{ip.String()}
		if ip.Is6() {
			forms = append(forms, ip.StringExpanded())
			if ip.Zone() == "" {
				forms = append(forms, strings.ToUpper(ip.String()), strings.ToUpper(ip.StringExpanded()))
			}
		}
	} else {
		forms = []string{strings.ToLower(name), strings.ToUpper(name)}
	}
	var names []string
	for _, form := range forms {
		if port == "3306" {
			names = append(names, form)
			if strings.Contains(form, ":") {
				names = append(names, "["+form+"]")
			}
		}
		names = append(names, net.JoinHostPort(form, port))
	}
	return append([]string{names[0], host}, names[1:]...)
}
