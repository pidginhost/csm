package emailspool

import (
	_ "embed"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Policies is the loaded contents of the php_relay policies_dir. Used by
// Stage 1 (mailer classes, http_proxy_ranges) and Stage 2 (policy_blocks). Each
// data file has its own schema; failing to parse one file does not abort
// the whole load -- each category degrades independently.
type Policies struct {
	mu             sync.RWMutex
	suspiciousMail []string
	safeMail       []string
	proxyNets      []*net.IPNet
	// selfIPs are the host's own interface addresses. PHP-relay Path 4
	// (HTTP-IP fanout) treats them as proxy-equivalent so WordPress cron
	// and any other local loopback-to-public traffic does not page on
	// "one IP triggered N scripts". Populated by RefreshSelfIPs.
	selfIPs []net.IP
}

// hostIPsFunc returns the set of non-loopback host IPs to treat as self.
// Package-level so tests can inject deterministic addresses.
var hostIPsFunc = enumerateHostIPs

// enumerateHostIPs reads every IPv4/IPv6 address bound to a non-loopback
// interface. Errors from net.InterfaceAddrs (extremely rare; only on syscall
// failure) drop us to an empty list; loopback fallback in IsProxyIP still
// covers 127/8 and ::1.
func enumerateHostIPs() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		out = append(out, ip)
	}
	return out
}

// RefreshSelfIPs re-enumerates host addresses and replaces the cached set.
// Safe to call concurrently with IsProxyIP. LoadPolicies / Reload call this
// automatically so SIGHUP picks up cPanel alias IP additions without code
// changes to callers; exposed for tests and the daemon Flow E ticker.
func (p *Policies) RefreshSelfIPs() {
	ips := hostIPsFunc()
	p.mu.Lock()
	p.selfIPs = ips
	p.mu.Unlock()
}

type mailerClassesYAML struct {
	Version    int      `yaml:"version"`
	Suspicious []string `yaml:"suspicious"`
	Safe       []string `yaml:"safe"`
}

//nolint:unused // consumed by E2/E3
type httpProxyRangesYAML struct {
	Version int `yaml:"version"`
	// yaml.v3 drops nulls from []string. Keep them so an unfinished list
	// cannot be mistaken for an explicitly empty one.
	CIDRs []*string `yaml:"cidrs"`
}

// defaultProxyRanges is the built-in http_proxy_ranges.yaml. Packages
// create policies_dir empty, so without it every per-IP path would see
// CDN edges and payment webhooks as visitors.
//
//go:embed embed/http_proxy_ranges.yaml
var defaultProxyRanges []byte

var builtInProxyRanges = mustProxyRanges(defaultProxyRanges)

func mustProxyRanges(data []byte) httpProxyRangesYAML {
	var raw httpProxyRangesYAML
	if err := yaml.Unmarshal(data, &raw); err != nil {
		panic("embedded http_proxy_ranges.yaml: " + err.Error())
	}
	return raw
}

// parseProxyCIDRs parses http_proxy_ranges.yaml entries; a bare IP counts
// as /32 or /128. Invalid entries are reported and skipped. The result is
// never nil, so an explicit empty list stays distinguishable from a failed
// load.
func parseProxyCIDRs(cidrs []*string, setErr func(error)) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if c == nil {
			setErr(errors.New("null CIDR in http_proxy_ranges.yaml"))
			continue
		}
		s := strings.TrimSpace(*c)
		if ip := net.ParseIP(s); ip != nil {
			bits := 128
			if v4 := ip.To4(); v4 != nil {
				ip, bits = v4, 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			setErr(fmt.Errorf("invalid CIDR %q in http_proxy_ranges.yaml: %w", *c, err))
			continue
		}
		nets = append(nets, n)
	}
	return nets
}

// LoadPolicies reads all known policy files in dir. A missing
// mailer_classes.yaml means no entries; a missing, unreadable or corrupt
// http_proxy_ranges.yaml means the built-in list. Corrupt files return an
// error per file but do not abort the load. The returned Policies is safe
// for concurrent use.
func LoadPolicies(dir string) (*Policies, error) {
	p := &Policies{}
	if err := p.load(dir); err != nil {
		return p, err
	}
	return p, nil
}

func (p *Policies) load(dir string) error {
	p.mu.Lock()
	// Refresh self IPs alongside file-backed policies so SIGHUP picks up
	// any cPanel alias IP additions that landed since startup.
	p.selfIPs = hostIPsFunc()
	defer p.mu.Unlock()

	var firstErr error
	setErr := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}

	// mailer_classes.yaml
	// #nosec G304 -- dir is the operator-supplied policy directory; filename is a fixed literal under it.
	if data, err := os.ReadFile(filepath.Join(dir, "mailer_classes.yaml")); err == nil {
		var raw mailerClassesYAML
		if uerr := yaml.Unmarshal(data, &raw); uerr != nil {
			setErr(fmt.Errorf("parse mailer_classes.yaml: %w", uerr))
		} else {
			p.suspiciousMail = lowerList(raw.Suspicious)
			p.safeMail = lowerList(raw.Safe)
		}
	} else if !os.IsNotExist(err) {
		setErr(fmt.Errorf("read mailer_classes.yaml: %w", err))
	}

	// http_proxy_ranges.yaml: an operator file replaces the built-in list,
	// and a missing one means the built-in list. An unreadable or unparsable
	// file keeps the last good list (the built-in one on first load), so a
	// broken file never empties the exemption list. A file without a cidrs
	// key (empty, truncated) or without one valid entry is unparsable;
	// "cidrs: []" is a deliberate empty list.
	var nets []*net.IPNet
	// #nosec G304 -- dir is the operator-supplied policy directory; filename is a fixed literal under it.
	data, err := os.ReadFile(filepath.Join(dir, "http_proxy_ranges.yaml"))
	switch {
	case os.IsNotExist(err):
		nets = parseProxyCIDRs(builtInProxyRanges.CIDRs, setErr)
	case err != nil:
		setErr(fmt.Errorf("read http_proxy_ranges.yaml: %w", err))
	default:
		var op httpProxyRangesYAML
		if uerr := yaml.Unmarshal(data, &op); uerr != nil {
			setErr(fmt.Errorf("parse http_proxy_ranges.yaml: %w", uerr))
		} else if op.CIDRs == nil {
			setErr(errors.New("parse http_proxy_ranges.yaml: no cidrs list"))
		} else {
			var entryErr error
			nets = parseProxyCIDRs(op.CIDRs, func(err error) {
				if entryErr == nil {
					entryErr = err
				}
			})
			// An entry error alone would read as one skipped entry.
			if len(nets) == 0 && len(op.CIDRs) > 0 {
				entryErr = fmt.Errorf("http_proxy_ranges.yaml rejected: no valid cidrs (first error: %w)", entryErr)
				nets = nil
			}
			if entryErr != nil {
				setErr(entryErr)
			}
		}
	}
	// proxyNets is nil only before the first load.
	if nets == nil && p.proxyNets == nil {
		nets = parseProxyCIDRs(builtInProxyRanges.CIDRs, setErr)
	}
	if nets != nil {
		p.proxyNets = nets
	}

	return firstErr
}

// Reload refreshes from dir while keeping previous values for any category
// whose new file is corrupt (existing reload-error contract). Used by SIGHUP.
//
//nolint:unused // consumed by E3
func (p *Policies) Reload(dir string) error {
	return p.load(dir)
}

// MailerSuspicious reports whether x-mailer header matches any suspicious
// substring. Substrings, not exact match.
func (p *Policies) MailerSuspicious(xMailer string) bool {
	if xMailer == "" {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	low := strings.ToLower(xMailer)
	for _, s := range p.suspiciousMail {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// MailerSafe reports whether x-mailer matches any safe substring.
func (p *Policies) MailerSafe(xMailer string) bool {
	if xMailer == "" {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	low := strings.ToLower(xMailer)
	for _, s := range p.safeMail {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// IsProxyIP reports whether ip falls within any configured CDN/proxy CIDR,
// is one of the host's own interface addresses, or is a loopback address.
// Used by Path 4 to skip fanout counting for IPs that are CDN front IPs,
// the local host (WordPress cron, panel-internal callbacks), or 127/::1.
func (p *Policies) IsProxyIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	if p.IsHostIP(ip) {
		return true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, n := range p.proxyNets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// IsHostIP reports whether ip is a loopback address or one of the host's own
// interface addresses.
func (p *Policies) IsHostIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	if parsed.IsLoopback() {
		return true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, self := range p.selfIPs {
		if self.Equal(parsed) {
			return true
		}
	}
	return false
}

func lowerList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
