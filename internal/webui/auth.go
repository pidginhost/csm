package webui

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall/rollback"
	"github.com/pidginhost/csm/internal/session"
	"github.com/pidginhost/csm/internal/webmfa"
)

// --- Authentication ---

// tokenHasScope reports whether the credentials in r grant at least the
// requested scope. "read" is granted by read and admin tokens, "unban" by
// unban and admin tokens, and "admin" only by admin-scope tokens.
// Constant-time compare against every configured token. Browser sessions
// bind to the named administrator credential that created them; the API
// credential itself is never accepted from a cookie.
func (s *Server) tokenHasScope(r *http.Request, want string) bool {
	// Browser cookie session
	if _, ok := s.cookieTokenWithScope(r, want); ok {
		return true
	}

	// Bearer token
	_, ok := s.bearerTokenWithScope(r, want)
	return ok
}

func (s *Server) cookieTokenWithScope(r *http.Request, want string) (string, bool) {
	return s.cookieSessionToken(r, want, sessionActivity(r))
}

// sessionActivity reports whether a request is the operator's own activity,
// which extends an idle browser session: a page load, or an API call the UI
// marks with X-CSM-Active because it followed the operator's input. Timer
// polls and the event stream do not, so a page left open still reaches the
// idle timeout.
func sessionActivity(r *http.Request) bool {
	if r.URL.Path == "/metrics" || r.URL.Path == "/api/v1/events" {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		return r.Header.Get("X-CSM-Active") == "1"
	}
	if r.Method != http.MethodGet {
		return false
	}
	// Fetches can poll HTML pages too. Only navigation counts as a page
	// load; older browsers identify it by Accept instead of Fetch Metadata.
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

func (s *Server) cookieSessionToken(r *http.Request, want string, touch bool) (string, bool) {
	tok, ok := s.cookieSessionCredential(r, want, touch)
	return tok.Token, ok
}

func (s *Server) cookieSessionCredential(r *http.Request, want string, touch bool) (config.WebUIToken, bool) {
	c, err := r.Cookie("csm_auth")
	if err != nil {
		return config.WebUIToken{}, false
	}
	// Check the source before touching, so a cookie used from outside the
	// credential's addresses cannot keep its session from idling out.
	tok, ok := s.sessionCredential(c.Value, want, false)
	if !ok || !tok.AcceptsFrom(requestAddr(r)) {
		return config.WebUIToken{}, false
	}
	if touch {
		return s.sessionCredential(c.Value, want, true)
	}
	return tok, true
}

// requestAddr is the TCP peer. Credential decisions never trust forwarded
// headers.
func requestAddr(r *http.Request) netip.Addr {
	addr, _ := netip.ParseAddr(clientIPKey(r.RemoteAddr))
	return addr
}

func (s *Server) sessionCredential(secret, want string, touch bool) (config.WebUIToken, bool) {
	if s.sessions == nil || (s.mfa != nil && s.mfa.LoadError() != nil) {
		return config.WebUIToken{}, false
	}
	rec, err := s.sessions.Access(secret, s.sessionNow(), touch)
	if err != nil {
		return config.WebUIToken{}, false
	}
	if tok, ok := s.credentialForRecord(rec, want); ok {
		return tok, true
	}
	// A removed, rotated or downgraded login credential cannot leave a
	// browser session active, even if a caller changes config in place.
	_ = s.sessions.Revoke(rec.ID)
	return config.WebUIToken{}, false
}

func (s *Server) credentialForRecord(rec session.Record, want string) (config.WebUIToken, bool) {
	_, revision := s.enrollmentState(rec.Name)
	for _, tok := range s.cfg.WebUI.Tokens {
		if tok.Name == rec.Name && sessionBinding(tok.Token, revision) == rec.Credential && tok.Scope == "admin" && webUITokenAllows(tok, want, s.sessionNow()) {
			return tok, true
		}
	}
	return config.WebUIToken{}, false
}

func (s *Server) bearerTokenWithScope(r *http.Request, want string) (string, bool) {
	tok, ok := s.bearerCredentialWithScope(r, want)
	return tok.Token, ok
}

func (s *Server) bearerCredentialWithScope(r *http.Request, want string) (config.WebUIToken, bool) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return config.WebUIToken{}, false
	}
	supplied := strings.TrimPrefix(auth, "Bearer ")
	if supplied == "" {
		return config.WebUIToken{}, false
	}
	for _, tok := range s.cfg.WebUI.Tokens {
		if webUITokenMatches(supplied, tok) && webUITokenAllows(tok, want, s.sessionNow()) && tok.AcceptsFrom(requestAddr(r)) {
			if s.bearerRefused(tok, clientIPKey(r.RemoteAddr)) {
				return config.WebUIToken{}, false
			}
			return tok, true
		}
	}
	return config.WebUIToken{}, false
}

// bearerRefusedLogEvery bounds the refusal log per credential: one request
// resolves its bearer several times.
const bearerRefusedLogEvery = time.Minute

// bearerRefused reports whether tok may not act as an API bearer. A token
// enrolled for MFA is browser-only, or the code would be one header away.
func (s *Server) bearerRefused(tok config.WebUIToken, addr string) bool {
	// Only admin tokens can be enrolled, so a fail-closed manager, which
	// reports every name enrolled, never locks out read or unban tokens.
	if tok.Scope != "admin" || s.mfa == nil || !s.mfa.Enrolled(tok.Name) {
		return false
	}
	now := s.sessionNow()
	s.mfaRefusalMu.Lock()
	last, logged := s.mfaRefusalLog[tok.Name]
	quiet := logged && now.Sub(last) < bearerRefusedLogEvery
	if !quiet {
		// Keys are configured token names, so the map stays small.
		s.mfaRefusalLog[tok.Name] = now
	}
	s.mfaRefusalMu.Unlock()
	// Unreadable enrollments are a server fault, not misuse of the token.
	loadErr := s.mfa.LoadError()
	if !quiet {
		if loadErr != nil {
			log.Printf("webui: bearer refused: credential %q: MFA state unreadable", tok.Name)
		} else {
			log.Printf("webui: bearer refused: credential %q is browser-only (MFA)", tok.Name)
		}
	}
	if loadErr == nil {
		s.raiseMFAFinding(tok.Name, alert.Finding{
			Severity:  alert.High,
			Check:     "webui_mfa_failed",
			Message:   fmt.Sprintf("Admin credential %q requires MFA but was sent as an API token", tok.Name),
			Details:   mfaFindingDetails(tok.Name, addr),
			Timestamp: now,
		})
	}
	return true
}

// mfaFindingEvery bounds MFA findings to one per check and credential, so
// a guessing loop or a script retrying its bearer raises one alert.
const mfaFindingEvery = 10 * time.Minute

// raiseMFAFinding sends f to the finding sink unless one with the same check
// was sent for name inside mfaFindingEvery.
func (s *Server) raiseMFAFinding(name string, f alert.Finding) {
	if s.findingSink == nil {
		return
	}
	now := s.sessionNow()
	key := [2]string{f.Check, name}
	s.mfaFindingMu.Lock()
	for k, at := range s.mfaFindingLast {
		if now.Sub(at) >= mfaFindingEvery {
			delete(s.mfaFindingLast, k)
		}
	}
	_, quiet := s.mfaFindingLast[key]
	if !quiet {
		if s.mfaFindingLast == nil {
			s.mfaFindingLast = make(map[[2]string]time.Time)
		}
		s.mfaFindingLast[key] = now
	}
	s.mfaFindingMu.Unlock()
	if !quiet {
		s.findingSink(f)
	}
}

// mfaFindingDetails names the credential and the TCP peer. The address stays
// out of SourceIP so no automatic response acts on it.
func mfaFindingDetails(name, addr string) string {
	return fmt.Sprintf("Credential: %s\nClient address: %s", name, addr)
}

func webUITokenMatches(supplied string, tok config.WebUIToken) bool {
	return supplied != "" &&
		tok.Token != "" &&
		subtle.ConstantTimeCompare([]byte(supplied), []byte(tok.Token)) == 1
}

func webUITokenAllows(tok config.WebUIToken, want string, now time.Time) bool {
	if !config.WebUITokenCurrent(tok.IssuedAt, tok.ExpiresAt, now) {
		return false
	}
	switch want {
	case "read":
		return tok.Scope == "read" || tok.Scope == "admin"
	case "unban":
		return tok.Scope == "unban" || tok.Scope == "admin"
	case "admin":
		return tok.Scope == "admin"
	default:
		return false
	}
}

// credentialAttemptsPerMinute bounds credential guesses per client. Login
// form submissions and failed bearer tokens share it: both guess the same
// secrets, and the API budget of hundreds of requests a minute would let a
// token be guessed at API speed.
const credentialAttemptsPerMinute = 5

// recentCredentialAttempts returns the client's attempts inside the last
// minute. The caller holds loginMu.
func (s *Server) recentCredentialAttempts(ip string, now time.Time) []time.Time {
	var recent []time.Time
	for _, t := range s.loginAttempts[ip] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	return recent
}

// takeCredentialAttempt records one attempt and reports whether the client
// was still inside its budget. Check and record share one critical section so
// concurrent guesses cannot overshoot it.
func (s *Server) takeCredentialAttempt(ip string) bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now := time.Now()
	recent := s.recentCredentialAttempts(ip, now)
	if len(recent) >= credentialAttemptsPerMinute {
		return false
	}
	if _, tracked := s.loginAttempts[ip]; !tracked {
		boundRateLimitMap(s.loginAttempts, now.Add(-time.Minute))
	}
	s.loginAttempts[ip] = append(recent, now)
	return true
}

func carriesBearer(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// knownWebUIBearer recognizes UI and metrics credentials for guess
// accounting only. Each endpoint must still enforce its own scope.
func (s *Server) knownWebUIBearer(r *http.Request) bool {
	_, known := s.bearerCredentialWithScope(r, "read")
	if !known {
		_, known = s.bearerCredentialWithScope(r, "unban")
	}
	return known || s.metricsBearerMatches(r)
}

// refuseSpentBearer answers a request that presents a bearer token from a
// client with no attempts left. It runs before the token is compared, so a
// blocked client learns nothing from the response, right token or wrong.
// The budget check, credential comparison and failed-attempt charge share a
// critical section; otherwise concurrent requests can all pass the check.
func (s *Server) refuseSpentBearer(w http.ResponseWriter, r *http.Request) bool {
	if !carriesBearer(r) {
		return false
	}
	ip := rateLimitKey(r.RemoteAddr)
	s.loginMu.Lock()
	now := time.Now()
	recent := s.recentCredentialAttempts(ip, now)
	spent := len(recent) >= credentialAttemptsPerMinute
	if !spent {
		known := s.knownWebUIBearer(r)
		if !known {
			_, known = mcpTokenFor(s.cfg.MCP.Tokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		}
		// A valid credential outside its scope is not a guess, including
		// the independently rotatable metrics and MCP credentials.
		if !known {
			if _, tracked := s.loginAttempts[ip]; !tracked {
				boundRateLimitMap(s.loginAttempts, now.Add(-time.Minute))
			}
			s.loginAttempts[ip] = append(recent, now)
		}
	}
	s.loginMu.Unlock()
	if !spent {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSONError(w, "Too many failed token attempts", http.StatusTooManyRequests)
	} else {
		http.Error(w, "Too many failed token attempts", http.StatusTooManyRequests)
	}
	return true
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return s.requireScope("admin", next)
}

// requireScope admits browser sessions, which are always admin, and bearer
// tokens that grant want.
func (s *Server) requireScope(want string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.refuseSpentBearer(w, r) {
			return
		}
		if tok, ok := s.cookieSessionCredential(r, want, sessionActivity(r)); ok {
			next.ServeHTTP(w, withAuditActor(r, tok.Name, "browser", tok.Scope))
			return
		}
		if tok, ok := s.bearerCredentialWithScope(r, want); ok {
			next.ServeHTTP(w, withAuditActor(r, tok.Name, "api", tok.Scope))
			return
		}
		// API calls get 401 JSON; browser requests get redirect to login
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSONError(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
}

func (s *Server) requireRead(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.refuseSpentBearer(w, r) {
			return
		}
		if s.tokenHasScope(r, "read") {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		// API calls get 401 JSON; browser requests get redirect to login
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSONError(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
}

// adminCredential uses the scope captured at authorization so expiry while
// reading a request body cannot change the release kind. Direct callers
// resolve credentials without extending the session.
func (s *Server) adminCredential(r *http.Request) bool {
	if actor, ok := r.Context().Value(auditActorKey{}).(auditActor); ok {
		return actor.scope == "admin"
	}
	if _, ok := s.cookieSessionCredential(r, "admin", false); ok {
		return true
	}
	_, ok := s.bearerCredentialWithScope(r, "admin")
	return ok
}

// isAuthenticated is a thin shim used by handleLogin and metrics_api.
// New callers should prefer tokenHasScope directly.
func (s *Server) isAuthenticated(r *http.Request) bool {
	return s.tokenHasScope(r, "admin")
}

// clientIPKey strips the port from a net/http RemoteAddr for use as a
// per-client rate-limit key, handling bracketed IPv6 ([::1]:443 -> ::1).
// Falls back to the raw value when there is no host:port to split, so a
// missing port never collapses distinct clients onto one key.
func clientIPKey(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// rateLimitKey is the client a rate limit counts: the IPv4 address, or the
// /64 of an IPv6 address, since one IPv6 client is routed a whole /64 and can
// rotate addresses inside it.
func rateLimitKey(remoteAddr string) string {
	host := clientIPKey(remoteAddr)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.WithZone("").Unmap()
	if ip.Is4() {
		return ip.String()
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && s.refuseSpentBearer(w, r) {
		return
	}
	if r.Method == http.MethodGet && s.isAuthenticated(r) {
		http.Redirect(w, r, loginLanding(), http.StatusFound)
		return
	}

	if r.Method == http.MethodGet {
		s.renderTemplate(w, r, "login.html", loginPage{ShowCode: s.showCodeField()})
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// One credential budget per client (IPv4 address or IPv6 /64), shared
	// with failed API tokens.
	if !s.takeCredentialAttempt(rateLimitKey(r.RemoteAddr)) {
		http.Error(w, "Too many login attempts", http.StatusTooManyRequests)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	token := r.PostForm.Get("token")
	page := loginPage{ShowCode: s.showCodeField(), Error: "Invalid token"}
	if page.ShowCode {
		page.Error = "Invalid token or code"
	}
	// Only admin-scope tokens may log in via the browser form.
	var loginName string
	if token != "" {
		for _, tok := range s.cfg.WebUI.Tokens {
			if webUITokenMatches(token, tok) && webUITokenAllows(tok, "admin", s.sessionNow()) && tok.AcceptsFrom(requestAddr(r)) {
				loginName = tok.Name
				break
			}
		}
	}
	if loginName == "" {
		// Failed logins go to the daemon log, not the UI audit trail: they
		// are unauthenticated, and addresses from a whole network could
		// otherwise rotate operator history out of the audit file.
		// #nosec G706 -- RemoteAddr is the TCP peer address net/http sets, not request content.
		log.Printf("webui: failed browser login from %s", safeLogString(clientIPKey(r.RemoteAddr)))
		s.renderTemplate(w, r, "login.html", page)
		return
	}

	// A second-factor refusal renders the wrong-token page, so the response
	// never tells which factor failed.
	withMFA, revision := s.enrollmentState(loginName)
	switch {
	case withMFA:
		if res := s.mfa.Check(loginName, session.Hash(token), r.PostFormValue("code")); res.Outcome != webmfa.OK {
			// #nosec G706 -- RemoteAddr is the TCP peer address net/http sets; the name comes from config.
			log.Printf("webui: failed browser login from %s: credential %q second factor %s", safeLogString(clientIPKey(r.RemoteAddr)), loginName, res.Outcome)
			// Only a correct token reaches the code check, so a wrong code
			// means whoever sent it holds the token. A replayed code was
			// genuine, most often a double submit, so it raises nothing.
			if res.Outcome == webmfa.Wrong {
				s.raiseMFAFinding(loginName, alert.Finding{
					Severity:  alert.High,
					Check:     "webui_mfa_failed",
					Message:   fmt.Sprintf("Admin credential %q was used with a wrong MFA code", loginName),
					Details:   mfaFindingDetails(loginName, clientIPKey(r.RemoteAddr)),
					Timestamp: s.sessionNow(),
				})
			}
			if res.LockedNow {
				s.raiseMFAFinding(loginName, alert.Finding{
					Severity:  alert.Critical,
					Check:     "webui_mfa_lockout",
					Message:   fmt.Sprintf("Admin credential %q is locked out after repeated wrong MFA codes", loginName),
					Details:   mfaFindingDetails(loginName, clientIPKey(r.RemoteAddr)),
					Timestamp: s.sessionNow(),
				})
			}
			s.renderTemplate(w, r, "login.html", page)
			return
		}
	case s.cfg.WebUI.RequireMFA:
		// #nosec G706 -- RemoteAddr is the TCP peer address net/http sets; the name comes from config.
		log.Printf("webui: refused browser login from %s: credential %q is not enrolled for MFA", safeLogString(clientIPKey(r.RemoteAddr)), loginName)
		page.Error = "This credential requires MFA. Enroll it on the server: csm webui mfa enroll " + webmfa.CLIName(loginName)
		s.renderTemplate(w, r, "login.html", page)
		return
	}
	if s.loginSessionHook != nil {
		s.loginSessionHook()
	}

	if s.sessions == nil {
		http.Error(w, "Session store unavailable", http.StatusServiceUnavailable)
		return
	}
	previous := ""
	if c, err := r.Cookie("csm_auth"); err == nil {
		// Reauthentication already proved the new login credential. Look up
		// the old session without touching it, and retain storage errors so
		// a failed lookup cannot silently turn rotation into a fresh login.
		_, err := s.sessions.Access(c.Value, s.sessionNow(), false)
		if err != nil && !errors.Is(err, session.ErrInvalid) {
			http.Error(w, "Session store unavailable", http.StatusServiceUnavailable)
			return
		}
		if err == nil {
			previous = c.Value
		}
	}
	secret, record, err := s.sessions.Create(loginName, sessionBinding(token, revision), previous, clientIPKey(r.RemoteAddr), r.UserAgent(), s.sessionNow())
	if errors.Is(err, session.ErrFull) {
		// The Sessions page needs a login, so name the recovery paths here.
		http.Error(w, "Browser session limit reached. Wait for idle sessions to expire, or revoke sessions with an admin API token.", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		http.Error(w, "Cannot create browser session", http.StatusServiceUnavailable)
		return
	}
	// An enrollment confirmed or removed after the check above revoked
	// this credential's sessions before this one existed, so the session
	// rests on a factor decision that no longer holds. Its secret never
	// left the server, so a failed revoke leaves nothing usable.
	if _, current := s.enrollmentState(loginName); current != revision {
		_ = s.sessions.Revoke(record.ID)
		page.ShowCode, page.Error = true, "Invalid token or code"
		s.renderTemplate(w, r, "login.html", page)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "csm_auth",
		Value:    secret,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(record.Expires.Sub(record.Created).Seconds()),
		Expires:  record.Expires,
	})
	details := "browser session started"
	if withMFA {
		details += " with mfa"
	}
	s.auditLogAs(r, loginName, "browser", "login", loginName, details)
	http.Redirect(w, r, loginLanding(), http.StatusFound)
}

func (s *Server) enrollmentState(name string) (bool, uint64) {
	if s.mfa == nil {
		return false, 0
	}
	return s.mfa.State(name)
}

// The revision binds the session to the factor that authorized it. Checking
// the binding also invalidates old cookies when their store cleanup fails.
func sessionBinding(token string, revision uint64) string {
	fingerprint := session.Hash(token)
	if revision == 0 {
		return fingerprint
	}
	return fingerprint + ":" + strconv.FormatUint(revision, 10)
}

// loginPage is the login template's data.
type loginPage struct {
	Error    string
	ShowCode bool
}

// showCodeField reports whether the login form asks for a TOTP code. A
// manager that failed to load treats every credential as enrolled.
func (s *Server) showCodeField() bool {
	if s.cfg.WebUI.RequireMFA {
		return true
	}
	return s.mfa != nil && (s.mfa.LoadError() != nil || len(s.mfa.List()) > 0)
}

// loginLanding is the dashboard, or the firewall settings while a tentative
// apply waits for Confirm: its restart signed every browser out, and only
// that page shows the Confirm banner.
func loginLanding() string {
	if mgr := rollback.Global(); mgr != nil && mgr.Status().Pending {
		return "/settings?section=firewall"
	}
	return "/dashboard"
}

// --- Logout ---

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if c, err := r.Cookie("csm_auth"); err == nil && s.sessions != nil {
		rec, err := s.sessions.Access(c.Value, s.sessionNow(), false)
		if err != nil && !errors.Is(err, session.ErrInvalid) {
			http.Error(w, "Cannot revoke browser session", http.StatusServiceUnavailable)
			return
		}
		if err == nil {
			if err = s.sessions.Revoke(rec.ID); err != nil {
				http.Error(w, "Cannot revoke browser session", http.StatusServiceUnavailable)
				return
			}
			s.auditLogAs(r, rec.Name, "browser", "logout", rec.Name, "browser session ended")
		}
	}
	clearBrowserCookie(w)
	http.Redirect(w, r, "/login", http.StatusFound)
}

func clearBrowserCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "csm_auth",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1, // delete cookie
	})
}
