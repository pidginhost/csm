package checks

import (
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/crawlid"
)

// decodeURLText undoes one level of percent-encoding, as a web server or PHP
// does. A malformed escape stays as written.
func decodeURLText(s string, plusSpace bool) string {
	escapes := "%"
	if plusSpace {
		escapes = "%+"
	}
	if !strings.ContainsAny(s, escapes) {
		return s
	}
	return string(crawlid.PercentDecode(s, plusSpace))
}

// RequestPaths returns every path a web server can read a logged request
// target as. All of them decode it once and drop the query. Servers differ on
// whether a script's trailing path or an encoded slash takes part in removing
// dot segments, and on whether "#" ends the path, so the path is returned as
// decoded, cleaned, and cut and cleaned. A cleaned path keeps its final slash.
func RequestPaths(target string) []string {
	raw, _, _ := strings.Cut(target, "?")
	var decoded string
	if !strings.HasPrefix(raw, "/") {
		// In absolute form the authority is not a path component. A log
		// can also contain an incomplete target, so keep the raw fallback.
		if u, err := url.ParseRequestURI(raw); err == nil && u.Host != "" {
			decoded = u.Path
			if decoded == "" {
				decoded = "/"
			}
		}
	}
	if decoded == "" {
		decoded = decodeURLText(raw, false)
	}
	paths := []string{decoded}
	add := func(p string) {
		clean := path.Clean("/" + p)
		if clean != "/" && (strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..")) {
			clean += "/"
		}
		if !slices.Contains(paths, clean) {
			paths = append(paths, clean)
		}
	}
	add(decoded)
	if end := strings.IndexAny(decoded, "#?\x00"); end >= 0 {
		add(decoded[:end])
	}
	return paths
}

// PathsNameScript reports whether one of paths, as RequestPaths returns them,
// runs the script called name in any directory.
func PathsNameScript(paths []string, name string) bool {
	for _, p := range paths {
		for part := range strings.SplitSeq(p, "/") {
			if part == name {
				return true
			}
		}
	}
	return false
}

var phpNameChars = strings.NewReplacer(" ", "_", ".", "_", "[", "_")

// phpQueryName is the variable PHP registers for a raw query parameter name.
// An array name stays unlike any plain one.
func phpQueryName(raw string) string {
	name, _, _ := strings.Cut(strings.TrimLeft(decodeURLText(raw, true), " "), "\x00")
	return phpNameChars.Replace(name)
}

// wpUserLookup reports whether a request, whose target reads as paths, asks
// WordPress to name its users, and the single user it asks for. The id is
// empty for a request that counts each time it is made. One that names more
// than one lookup is such a request: which one is answered depends on PHP, and
// a fixed one would hide the others.
func wpUserLookup(paths []string, rec accessLogRecord) (id string, ok bool) {
	var ids, authors []string
	for _, p := range paths {
		if _, rest, found := strings.Cut(strings.ToLower(p), "/wp-json/wp/v2/users"); found {
			if user, lookup := restUserRoute(rest); lookup && !slices.Contains(ids, user) {
				ids = append(ids, user)
			}
		}
	}
	restUser, idParam := len(ids) > 0, false
	routed := paths[len(paths)-1]
	last := strings.TrimSuffix(routed, "/")
	frontPage := last == "" || last == "/index.php"
	authorFirst, restAnswers := false, false
	_, query, _ := strings.Cut(rec.target(), "?")
	for i, pair := range strings.Split(query, "&") {
		name, value, _ := strings.Cut(pair, "=")
		switch phpQueryName(name) {
		case "id":
			// WordPress prefers it to the id in a REST route.
			idParam = true
		case "rest_route":
			value = decodeURLText(value, true)
			// An empty route leaves the request to the front page. So may one
			// after the author, which PHP drops past its parameter limit.
			restAnswers = value != "" && value != "0" && len(authors) == 0
			route := "/" + strings.TrimLeft(strings.ToLower(value), "/")
			if rest, found := strings.CutPrefix(route, "/wp/v2/users"); found {
				if user, lookup := restUserRoute(rest); lookup {
					ids = append(ids, user)
					restUser = true
				}
			}
		case "author":
			// WordPress keeps the digits of the value and ignores the rest.
			value = decodeURLText(value, true)
			if !strings.ContainsAny(value, "0123456789") || wpAdminAuthorFilter(paths, value, rec.Status) {
				continue
			}
			authorFirst = authorFirst || i == 0
			authors = append(authors, value)
		}
	}
	// Shops, themes and REST clients filter by author as well, among other
	// parameters. Away from the front page only the redirect to an author's
	// archive, or the 404 for an unknown one, shows that WordPress looked.
	archiveResponse := rec.Status == 301 || rec.Status == 404
	if authorFirst || frontPage && !restAnswers || archiveResponse {
		// A directory index can be the home of a site below the root.
		// Only a bare number there is unambiguous enough to count on
		// every visit. The proxy and origin can log different statuses.
		_, file := path.Split(routed)
		bare := (file == "" || file == "index.php") && !strings.Contains(query, "&")
		if authorFirst && len(authors) == 1 && (frontPage || bare && strings.Trim(authors[0], "0123456789") == "") {
			authors[0] = ""
		}
		ids = append(ids, authors...)
	}
	if len(ids) != 1 || restUser && idParam {
		return "", len(ids) > 0
	}
	return ids[0], true
}

// restUserRoute reads what follows /wp/v2/users in a REST route. The
// signed-in user's own record names nobody new.
func restUserRoute(rest string) (id string, ok bool) {
	if rest != "" && rest[0] != '/' {
		return "", false
	}
	user, _, _ := strings.Cut(strings.TrimLeft(rest, "/"), "/")
	if user == "me" {
		return "", false
	}
	return user[:len(user)-len(strings.TrimLeft(user, "0123456789"))], true
}

// wpAdminAuthorFilter reports the admin list of posts or media narrowed to one
// author, which is how WordPress links each author's items. The list opens or
// sends the visitor to log in. Any other answer, or a path that runs through
// another script, comes from the site's front page, which names the author.
func wpAdminAuthorFilter(paths []string, author string, status int) bool {
	if status != 200 && status != 302 || strings.Trim(author, "0123456789") != "" {
		return false
	}
	for _, p := range paths {
		dir, file := path.Split(p)
		if !strings.HasSuffix(dir, "/wp-admin/") || strings.Contains(dir, ".php/") || file != "edit.php" && file != "upload.php" {
			return false
		}
	}
	return true
}
