package checks

import (
	"bytes"
	"fmt"
	"io/fs"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/platform"
)

// ModSecRequestLimits describes the per-address request limits in the CSM
// section of the cPanel ModSecurity file. Problem says why they cannot work.
type ModSecRequestLimits struct {
	Installed    bool
	Problem, Fix string
}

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
			l.Problem, l.Fix = requestLimitProblem(info, dest, bytes.Count(data[:begin], []byte("\n"))+1)
		}
		return l, true
	}
	return ModSecRequestLimits{}, false
}

// requestLimitProblem checks what the counters need from the rest of the
// Apache configuration. The CSM section starts at sectionLine of dest.
func requestLimitProblem(info platform.Info, dest string, sectionLine int) (problem, fix string) {
	switch mode := includedEngineMode(info, nil); mode {
	case "off", "detectiononly":
		return "SecRuleEngine is " + mode + ", so no request is refused",
			"set SecRuleEngine On in WHM > Security Center > ModSecurity"
	}
	conf := assembleApacheConfigFrom(auditWebConfigInput{}, findWebServerConfigPath(info))
	var dataDir string
	var opened *apacheConfigLine
	perAccount, loaded := false, false
	for i := range conf.Lines {
		line := conf.Lines[i]
		text := stripApacheComment(line.Text)
		if key := ipCollectionKey.FindStringSubmatch(text); key != nil {
			loaded = loaded || line.File == dest && line.Line > sectionLine
			if !loaded && opened == nil && !strings.EqualFold(key[1], "%{REMOTE_ADDR}") && !laterModSecPhase.MatchString(text) {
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
			// These run each site's requests as its account.
			perAccount = perAccount || strings.EqualFold(fields[1], "ruid2_module") || strings.EqualFold(fields[1], "mpm_itk_module")
		}
	}
	switch {
	case !loaded:
		return "the Apache configuration does not include the rules in " + dest,
			"include the file from the ModSecurity configuration, then reload Apache"
	case opened != nil:
		return fmt.Sprintf("%s:%d opens the ip collection first and with another key, so one client can get many counts", opened.File, opened.Line),
			"move that rule behind the CSM rules in " + dest + ", then reload Apache"
	case dataDir == "":
		return "SecDataDir is not set, so ModSecurity cannot store its counts",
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
		return fmt.Sprintf("SecDataDir %s is not a directory that %s can write, so ModSecurity cannot store its counts", dataDir, who),
			"create the directory or correct its permissions"
	}
	return "", ""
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
