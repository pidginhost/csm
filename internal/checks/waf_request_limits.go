package checks

import (
	"bytes"
	"fmt"
	"io/fs"
	"os/user"
	"path/filepath"
	"regexp"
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

var (
	ipCollectionKey  = regexp.MustCompile(`(?i)\binitcol:'?ip=([^,"'\s]+)`)
	laterModSecPhase = regexp.MustCompile(`(?i)\bphase:'?(?:[2-5]|request|response|logging)\b`)
)

// CheckModSecRequestLimits returns false when the host has no CSM section.
func CheckModSecRequestLimits(info platform.Info) (ModSecRequestLimits, bool) {
	for _, dest := range vpDestPaths {
		data, err := osFS.ReadFile(dest)
		if err != nil {
			continue
		}
		begin, _, ok := markerLineBounds(data, vpBeginMarker)
		if !ok {
			continue
		}
		section := data[begin:]
		if end := vpSectionEnd(section); end >= 0 {
			section = section[:end]
		}
		l := ModSecRequestLimits{Installed: ipCollectionKey.Match(section)}
		apache := info.WebServer == platform.WSApache
		switch {
		case l.Installed && !apache:
			l.Problem = fmt.Sprintf("%s still holds request limits that are not proven to work without Apache", dest)
			l.Fix = "restart csm, which rewrites its rules for this web server, then reload the web server"
		case !l.Installed && apache:
			l.Problem = fmt.Sprintf("%s holds no working request limits", dest)
			l.Fix = "restart csm, which installs its current rules, then reload the web server"
		case l.Installed:
			first := bytes.Count(data[:begin], []byte("\n")) + 1
			l.Disabled, l.Problem, l.Fix = requestLimitProblem(info, dest, section, first)
		}
		return l, true
	}
	return ModSecRequestLimits{}, false
}

// requestLimitProblem checks what the counters need from the rest of the
// Apache configuration. The CSM section starts at sectionLine of dest.
func requestLimitProblem(info platform.Info, dest string, section []byte, sectionLine int) (disabled []int, problem, fix string) {
	mode := includedEngineMode(info, nil)
	if mode == "off" || mode == "detectiononly" {
		return nil, "SecRuleEngine is " + mode + ", so no request is refused",
			"set SecRuleEngine On in WHM > Security Center > ModSecurity"
	}
	conf := assembleApacheConfigFrom(auditWebConfigInput{}, findWebServerConfigPath(info))
	overrides := filepath.Join(filepath.Dir(dest), "modsec2.csm-overrides.conf")
	sectionEnd := sectionLine + bytes.Count(section, []byte("\n"))
	var dataDir string
	var opened, removal *apacheConfigLine
	removed, siteScopes := 0, 0
	perAccount, loaded, module := false, false, false
	for i := range conf.Lines {
		line := conf.Lines[i]
		text := stripApacheComment(line.Text)
		if tag, isContainer, _ := parseApacheContainerTag(text); isContainer {
			switch {
			case !apacheEngineScopedContainer(tag.name):
			case tag.closing:
				siteScopes = max(siteScopes-1, 0)
			default:
				siteScopes++
			}
			continue
		}
		if ipCollectionKey.MatchString(text) {
			loaded = loaded || line.File == dest && line.Line > sectionLine
			if !loaded && opened == nil && !laterModSecPhase.MatchString(text) {
				opened = &line
			}
			continue
		}
		fields, _ := parseApacheDirectiveFields(text)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "secdatadir":
			dataDir = fields[1]
		case "loadmodule":
			module = module || strings.EqualFold(fields[1], "security2_module")
			// These run each site's requests as its account.
			perAccount = perAccount || strings.EqualFold(fields[1], "ruid2_module") || strings.EqualFold(fields[1], "mpm_itk_module")
		case "secruleremovebyid":
			// It takes away only rules read before it, and inside one site only
			// that site loses them.
			ids := removedLimitRules(strings.Join(fields[1:], " "), section)
			switch {
			case !loaded || siteScopes > 0 || len(ids) == 0:
			case line.File == overrides || line.File == dest && line.Line < sectionEnd:
				disabled = append(disabled, ids...)
			case removal == nil:
				removal, removed = &line, ids[0]
			}
		}
	}
	slices.Sort(disabled)
	disabled = slices.Compact(disabled)
	switch {
	case !loaded:
		return disabled, "the Apache configuration does not include the rules in " + dest,
			"include the file from the ModSecurity configuration, then reload Apache"
	case !module:
		return disabled, "the Apache configuration does not load ModSecurity (security2_module), so no request is refused",
			"install ModSecurity with EasyApache 4, then restart Apache"
	case mode == "":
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

// removedLimitRules returns the limit rules in section that a
// SecRuleRemoveById argument list names under the number they have there.
func removedLimitRules(args string, section []byte) []int {
	var ids []int
	for _, m := range ruleIDOrRange.FindAllStringSubmatch(args, -1) {
		first, _ := strconv.Atoi(m[1])
		last := first
		if m[2] != "" {
			last, _ = strconv.Atoi(m[2])
		}
		for _, id := range requestLimitRules {
			for _, form := range modsec.RuleIDForms(id) {
				if first <= form && form <= last && bytes.Contains(section, fmt.Appendf(nil, "id:%d,", form)) {
					ids = append(ids, id)
				}
			}
		}
	}
	return ids
}

func webServerCanWrite(dir fs.FileInfo, users []string, everyAccount bool) bool {
	mode := dir.Mode().Perm()
	if mode&0003 == 0003 {
		return true
	}
	owner, ok := dir.Sys().(*syscall.Stat_t)
	if everyAccount || !ok {
		return false
	}
	for _, name := range users {
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		if mode&0300 == 0300 && u.Uid == strconv.FormatUint(uint64(owner.Uid), 10) ||
			mode&0030 == 0030 && u.Gid == strconv.FormatUint(uint64(owner.Gid), 10) {
			return true
		}
	}
	return false
}
