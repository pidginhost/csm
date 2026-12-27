package checks

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/platform"
)

// ModSecRequestLimits describes the per-address request limits in the CSM
// section of the cPanel ModSecurity file. Problem says why they cannot work.
type ModSecRequestLimits struct {
	Installed    bool
	Disabled     []int // rules the operator turned off in CSM
	Problem, Fix string
}

// requestLimitRules are the rules of the limits. The last two set the clock
// window that the others count in.
var requestLimitRules = []int{9900006, 9900007, 9900113, 9900114, 9900123, 9900124, 9900160, 9900161}

// CheckModSecRequestLimits returns false when the host has no CSM section.
func CheckModSecRequestLimits(info platform.Info) (ModSecRequestLimits, bool) {
	for _, dest := range vpDestPaths {
		data, err := osFS.ReadFile(dest)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return ModSecRequestLimits{Problem: "cannot read " + dest, Fix: "check the file and run csm doctor as root"}, true
		}
		begin, _, ok := markerLineBounds(data, vpBeginMarker)
		if !ok {
			continue
		}
		section := data[begin:]
		end := vpSectionEnd(section)
		if end < 0 {
			return ModSecRequestLimits{Problem: "incomplete CSM section in " + dest, Fix: "restore the missing end marker and restart csm"}, true
		}
		rules, err := modsec.ParseCSMRules(bytes.NewReader(section[:end]))
		ids := make(map[int]int)
		complete := true
		for _, rule := range rules {
			if !slices.Contains(requestLimitRules, rule.ID) {
				continue
			}
			complete = complete && rule.Phase == 1 && ids[rule.ID] == 0
			switch rule.ID {
			case 9900007, 9900114, 9900124:
				complete = complete && rule.Action == "deny" && rule.StatusCode == 429
			default:
				complete = complete && rule.Action == "pass"
			}
			ids[rule.ID] = rule.LoadedID
		}
		l := ModSecRequestLimits{Installed: len(ids) != 0}
		switch {
		case err != nil:
			l.Problem, l.Fix = "cannot read the rules in "+dest, "check the ModSecurity configuration and restart csm"
		case info.WebServer != platform.WSApache:
			if l.Installed {
				l.Problem = fmt.Sprintf("%s still holds request limits that are not proven to work without Apache", dest)
				l.Fix = "restart csm, which rewrites its rules for this web server, then reload the web server"
			}
		case !complete || len(ids) != len(requestLimitRules):
			l.Problem = fmt.Sprintf("%s holds no working request limits", dest)
			if l.Installed {
				l.Problem = fmt.Sprintf("%s has incomplete or outdated request limits", dest)
			}
			l.Fix = "restart csm, which installs its current rules, then reload the web server"
		default:
			first := bytes.Count(data[:begin], []byte("\n")) + 1
			last := first + bytes.Count(section[:end], []byte("\n"))
			l.Disabled, l.Problem, l.Fix = requestLimitProblem(info, dest, ids, first, last)
		}
		return l, true
	}
	return ModSecRequestLimits{}, false
}

// requestLimitProblem checks the host-wide Apache settings in include order.
// A site or an inactive section cannot establish or remove a host-wide limit.
func requestLimitProblem(info platform.Info, dest string, ids map[int]int, first, last int) (disabled []int, problem, fix string) {
	conf := assembleApacheConfigFrom(auditWebConfigInput{}, findWebServerConfigPath(info))
	if len(conf.Issues) != 0 {
		issue := conf.Issues[0]
		return nil, fmt.Sprintf("cannot read the full Apache configuration at %s:%d", issue.File, issue.Line),
			"check the Apache includes and run csm doctor as root"
	}
	if !slices.ContainsFunc(conf.Lines, func(line apacheConfigLine) bool { return line.File == dest }) {
		return nil, "the Apache configuration does not include the rules in " + dest,
			"include the file from the ModSecurity configuration, then reload Apache"
	}
	overrides := filepath.Join(filepath.Dir(dest), "modsec2.csm-overrides.conf")
	var mode, dataDir string
	var opened, removal *apacheConfigLine
	removed, collections, chainPhase := 0, 0, 0
	perAccount, module := false, false
	type scope struct{ skip, conditional bool }
	stack := []scope{{}}
	for _, line := range conf.Lines {
		current := stack[len(stack)-1]
		inside := line.File == dest && line.Line > first && line.Line < last
		text := stripApacheComment(line.Text)
		if tag, isContainer, _ := parseApacheContainerTag(text); isContainer {
			if tag.closing {
				stack = stack[:len(stack)-1]
				continue
			}
			switch {
			case apacheEngineScopedContainer(tag.name):
				current.skip = true
			case strings.EqualFold(tag.name, "IfModule"):
				positive, known := activeModSecurityIfModule(tag.label)
				current.skip = current.skip || known && positive != module
				current.conditional = current.conditional || !known
			default:
				current.conditional = true
			}
			// The managed rules have one scope. Counting the openers alone
			// cannot confirm a deny hidden inside a narrower section.
			if inside && (current.skip || current.conditional) {
				return nil, fmt.Sprintf("cannot confirm the scope of CSM rules at %s:%d", dest, line.Line),
					"keep local sections outside the CSM rules and restart csm"
			}
			stack = append(stack, current)
			continue
		}
		if current.skip {
			continue
		}
		fields, _ := parseApacheDirectiveFields(text)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "secrule", "secaction":
			var actions string
			if strings.EqualFold(fields[0], "SecAction") {
				actions = fields[1]
			} else if len(fields) >= 4 {
				actions = fields[3]
			}
			phase, chain, opens := modsec.CollectionActions(actions)
			if chainPhase != 0 {
				phase = chainPhase
			}
			chainPhase = 0
			if chain {
				chainPhase = phase
			}
			if !opens || phase > 1 {
				continue
			}
			switch {
			case inside:
				collections++
			case collections == 0 && opened == nil:
				opened = &line
			default:
				continue
			}
		case "secruleengine":
			mode = strings.ToLower(strings.Join(fields[1:], " "))
		case "secdatadir":
			dataDir = fields[1]
		case "loadmodule":
			switch strings.ToLower(fields[1]) {
			case "security2_module":
				module = true
			case "ruid2_module", "mpm_itk_module":
				perAccount = true
			default:
				continue
			}
		case "secruleremovebyid":
			removedIDs := removedLimitRules(strings.Join(fields[1:], " "), ids)
			switch {
			case collections == 0 || len(removedIDs) == 0:
				continue
			case line.File == overrides || inside:
				disabled = append(disabled, removedIDs...)
			case removal == nil:
				removal, removed = &line, removedIDs[0]
			}
		default:
			continue
		}
		if current.conditional {
			return nil, fmt.Sprintf("cannot confirm conditional ModSecurity settings at %s:%d", line.File, line.Line),
				"check whether Apache applies this section"
		}
	}
	slices.Sort(disabled)
	disabled = slices.Compact(disabled)
	switch {
	case !module:
		return disabled, "the Apache configuration does not load ModSecurity (security2_module), so no request is refused",
			"install ModSecurity with EasyApache 4, then restart Apache"
	case collections == 0:
		return disabled, "Apache does not load the request limits server-wide", "check the scope of the include for " + dest
	case collections != 3:
		return disabled, "incomplete request counters in " + dest, "restart csm to install its current rules, then reload Apache"
	case mode == "off" || mode == "detectiononly":
		return disabled, "SecRuleEngine is " + mode + ", so no request is refused",
			"set SecRuleEngine On in WHM > Security Center > ModSecurity"
	case mode != "on":
		return disabled, "CSM finds no host-wide SecRuleEngine setting it can read, and without one ModSecurity refuses nothing",
			"set SecRuleEngine On in WHM > Security Center > ModSecurity"
	case removal != nil:
		return disabled, fmt.Sprintf("%s:%d removes rule %d, so its request limit does not work", removal.File, removal.Line, removed),
			"delete that number there, and turn the rule off on the ModSec Rules page if you do not want the limit, then reload Apache"
	case opened != nil:
		return disabled, fmt.Sprintf("%s:%d opens the ip collection first and with another key, so a client can get around the limits", opened.File, opened.Line),
			"move that rule behind the CSM rules in " + dest + ", then reload Apache"
	case dataDir == "":
		return disabled, "SecDataDir is not set, so ModSecurity cannot store its counts",
			"set SecDataDir to a directory the web server can write, then reload Apache"
	}
	if !filepath.IsAbs(dataDir) {
		dataDir = filepath.Join(conf.ServerRoot, dataDir)
	}
	dir, err := osFS.Stat(dataDir)
	if err != nil || !dir.IsDir() || !webServerCanWrite(dir, info.WebServerUsers(), perAccount) {
		who := "the web server"
		if perAccount {
			who = "every account, because Apache runs each site as its account,"
		}
		return disabled, fmt.Sprintf("SecDataDir %s is not a directory that %s can write, so ModSecurity cannot store its counts", dataDir, who),
			"create the directory or correct its permissions"
	}
	return disabled, "", ""
}

// Match only the numbering actually installed on this host.
func removedLimitRules(args string, installed map[int]int) []int {
	var ids []int
	for _, m := range ruleIDOrRange.FindAllStringSubmatch(args, -1) {
		first, _ := strconv.Atoi(m[1])
		last := first
		if m[2] != "" {
			last, _ = strconv.Atoi(m[2])
		}
		for _, id := range requestLimitRules {
			if form := installed[id]; first <= form && form <= last {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func webServerCanWrite(dir fs.FileInfo, users []string, everyAccount bool) bool {
	mode := dir.Mode().Perm()
	if everyAccount {
		return mode&0003 == 0003
	}
	owner, ok := dir.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	for _, name := range users {
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		// POSIX selects one class. An owner cannot fall back to group
		// or other permissions when its own bits deny access.
		bits := mode
		if u.Uid == strconv.FormatUint(uint64(owner.Uid), 10) {
			bits >>= 6
		} else {
			groups, err := u.GroupIds()
			if err != nil {
				continue
			}
			if slices.Contains(groups, strconv.FormatUint(uint64(owner.Gid), 10)) {
				bits >>= 3
			}
		}
		if bits&0003 == 0003 {
			return true
		}
	}
	return false
}
