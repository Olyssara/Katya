// Package web is the admin dashboard: server-rendered templ views with
// session authentication, CSRF protection and login rate limiting.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/secrets"
	"github.com/ClayzaAubert/Katya/internal/store"
	"github.com/a-h/templ"
)

//go:embed static
var staticFS embed.FS

const (
	cookieName       = "katya_session"
	sessionLifetime  = 12 * time.Hour
	maxLoginFailures = 5
	failureWindow    = 5 * time.Minute
	minPasswordLen   = 12
)

type session struct {
	AdminID     int64
	Username    string
	Role        string
	CSRF        string
	Expires     time.Time
	PendingTOTP bool   // password accepted, second factor still required
	totpSetup   []byte // enrollment secret while the setup page is open
}

type failureWindowState struct {
	count int
	start time.Time
}

// Server serves the dashboard. Sessions and login failures are in-memory:
// restarting the controller signs everyone out.
type Server struct {
	db           *sql.DB
	identity     *pqcrypto.Identity
	investigator Investigator
	planExecutor PlanExecutor
	skills       SkillSource
	mk           []byte // vault master key, for TOTP secret sealing
	hub          *EventHub
	mu           sync.Mutex
	sessions map[string]*session
	failures map[string]*failureWindowState
	now      func() time.Time
}

// Option configures the dashboard server.
type Option func(*Server)

// WithIdentity enables signed approvals with the controller identity.
func WithIdentity(id *pqcrypto.Identity) Option {
	return func(s *Server) { s.identity = id }
}

// WithInvestigator enables the incident investigation action.
func WithInvestigator(inv Investigator) Option {
	return func(s *Server) { s.investigator = inv }
}

// WithPlanExecutor enables executing an approved plan from the dashboard.
func WithPlanExecutor(ex PlanExecutor) Option {
	return func(s *Server) { s.planExecutor = ex }
}

// WithMasterKey enables TOTP (the secret is sealed with the vault key).
func WithMasterKey(mk []byte) Option {
	return func(s *Server) { s.mk = mk }
}

// WithSkills enables the skills management page.
func WithSkills(source SkillSource) Option {
	return func(s *Server) { s.skills = source }
}

// WithHub uses an existing event hub, so other components can publish into it.
func WithHub(hub *EventHub) Option {
	return func(s *Server) {
		if hub != nil {
			s.hub = hub
		}
	}
}

// New creates the dashboard server backed by db.
func New(db *sql.DB, opts ...Option) *Server {
	s := &Server{
		db:       db,
		hub:      NewEventHub(),
		sessions: make(map[string]*session),
		failures: make(map[string]*failureWindowState),
		now:      time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Register mounts the dashboard routes on mux.
func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", s.requireSession(s.handleOverview))
	mux.HandleFunc("GET /setup", s.handleSetupGet)
	mux.HandleFunc("POST /setup", s.handleSetupPost)
	mux.HandleFunc("GET /login", s.handleLoginGet)
	mux.HandleFunc("POST /login", s.handleLoginPost)
	mux.HandleFunc("POST /logout", s.requireSession(s.handleLogout))
	mux.HandleFunc("GET /login/totp", s.handleTOTPChallengeGet)
	mux.HandleFunc("POST /login/totp", s.handleTOTPChallengePost)
	mux.HandleFunc("GET /settings", s.requireAdmin(s.handleSettingsGet))
	mux.HandleFunc("POST /settings", s.requireAdmin(s.handleSettingsPost))
	mux.HandleFunc("POST /settings/provider", s.requireAdmin(s.handleAddProvider))
	mux.HandleFunc("POST /settings/provider/{index}/delete", s.requireAdmin(s.handleDeleteProvider))
	mux.HandleFunc("GET /totp/setup", s.requireSession(s.handleTOTPSetupGet))
	mux.HandleFunc("POST /totp/setup", s.requireSession(s.handleTOTPSetupPost))
	mux.HandleFunc("GET /mcp", s.requireSession(s.handleMCP))
	mux.HandleFunc("POST /mcp", s.requireAdmin(s.handleCreateMCP))
	mux.HandleFunc("POST /mcp/{id}/toggle", s.requireAdmin(s.handleToggleMCP))
	mux.HandleFunc("POST /mcp/{id}/delete", s.requireAdmin(s.handleDeleteMCP))
	mux.HandleFunc("GET /skills", s.requireSession(s.handleSkills))
	mux.HandleFunc("POST /skills/{name}/toggle", s.requireAdmin(s.handleToggleSkill))
	mux.HandleFunc("GET /services", s.requireSession(s.handleServices))
	mux.HandleFunc("POST /services", s.requireAdmin(s.handleCreateService))
	mux.HandleFunc("POST /services/{id}/toggle", s.requireAdmin(s.handleToggleService))
	mux.HandleFunc("POST /services/{id}/delete", s.requireAdmin(s.handleDeleteService))
	mux.HandleFunc("GET /servers", s.requireSession(s.handleServers))
	mux.HandleFunc("GET /servers/new", s.requireAdmin(s.handleNewServer))
	mux.HandleFunc("POST /servers", s.requireAdmin(s.handleCreateServer))
	mux.HandleFunc("POST /servers/{id}/delete", s.requireAdmin(s.handleDeleteServer))
	mux.HandleFunc("POST /servers/{id}/node", s.requireAdmin(s.handleLinkNode))
	mux.HandleFunc("GET /plans", s.requireSession(s.handlePlans))
	mux.HandleFunc("GET /fragments/plans", s.requireSession(s.handlePlansFragment))
	mux.HandleFunc("GET /plans/{id}", s.requireSession(s.handlePlan))
	mux.HandleFunc("POST /plans/{id}/approve", s.requireOperate(s.handleApprove))
	mux.HandleFunc("POST /plans/{id}/reject", s.requireOperate(s.handleReject))
	mux.HandleFunc("POST /plans/{id}/execute", s.requireOperate(s.handleExecute))
	mux.HandleFunc("GET /incidents", s.requireSession(s.handleIncidents))
	mux.HandleFunc("POST /incidents/{id}/investigate", s.requireOperate(s.handleInvestigate))
	mux.HandleFunc("GET /events", s.requireSession(s.handleEvents))

	if sub, err := fs.Sub(staticFS, "static"); err == nil {
		mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(sub)))
	}
}

func render(ctx context.Context, w http.ResponseWriter, status int, c templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = c.Render(ctx, w)
}

func (s *Server) adminCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins`).Scan(&n)
	return n, err
}

// --- setup ---

func (s *Server) handleSetupGet(w http.ResponseWriter, r *http.Request) {
	n, err := s.adminCount(r.Context())
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if n > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	render(r.Context(), w, http.StatusOK, setupPage("", ""))
}

func (s *Server) handleSetupPost(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	n, err := s.adminCount(r.Context())
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if n > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	username := strings.TrimSpace(r.FormValue("username"))
	password := []byte(r.FormValue("password"))
	defer clear(password)
	confirm := r.FormValue("confirm")

	switch {
	case username == "":
		render(r.Context(), w, http.StatusBadRequest, setupPage(username, "Username is required."))
		return
	case len(password) < minPasswordLen:
		render(r.Context(), w, http.StatusBadRequest,
			setupPage(username, fmt.Sprintf("Password must be at least %d characters.", minPasswordLen)))
		return
	case string(password) != confirm:
		render(r.Context(), w, http.StatusBadRequest, setupPage(username, "Passwords do not match."))
		return
	}

	hash, err := secrets.HashPassword(password)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if _, err := s.db.ExecContext(r.Context(),
		`INSERT INTO admins(username, password_hash, role, created_at) VALUES (?, ?, 'owner', ?)`,
		username, hash, s.now().Unix(),
	); err != nil {
		http.Error(w, "could not create the admin", http.StatusConflict)
		return
	}
	if _, err := store.AppendAudit(r.Context(), s.db, store.AuditEntry{
		Actor: username, Action: "admin.create", Target: username, Detail: `{"role":"owner"}`,
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- login / logout ---

func (s *Server) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	n, err := s.adminCount(r.Context())
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if n == 0 {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	render(r.Context(), w, http.StatusOK, loginPage("", ""))
}

func (s *Server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := []byte(r.FormValue("password"))
	defer clear(password)

	if s.rateLimited(username) {
		render(r.Context(), w, http.StatusTooManyRequests,
			loginPage(username, "Too many attempts. Try again in a few minutes."))
		return
	}

	var (
		id   int64
		hash string
		role string
	)
	err := s.db.QueryRowContext(r.Context(),
		`SELECT id, password_hash, role FROM admins WHERE username = ?`, username,
	).Scan(&id, &hash, &role)
	if errors.Is(err, sql.ErrNoRows) {
		// Burn comparable time so missing users are not distinguishable.
		_, _ = secrets.VerifyPassword(dummyHash(), password)
		s.recordFailure(username)
		_ = s.auditLogin(r, username, false)
		render(r.Context(), w, http.StatusUnauthorized, loginPage(username, "Invalid username or password."))
		return
	}
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}

	ok, err := secrets.VerifyPassword(hash, password)
	if err != nil || !ok {
		s.recordFailure(username)
		_ = s.auditLogin(r, username, false)
		render(r.Context(), w, http.StatusUnauthorized, loginPage(username, "Invalid username or password."))
		return
	}
	s.resetFailures(username)
	if err := s.auditLogin(r, username, true); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	var totpEnc []byte
	if err := s.db.QueryRowContext(r.Context(),
		`SELECT totp_secret_enc FROM admins WHERE id = ?`, id).Scan(&totpEnc); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	pendingTOTP := len(totpEnc) > 0

	token, sess, err := newSession(id, username, role, s.now())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sess.PendingTOTP = pendingTOTP
	s.mu.Lock()
	s.sessions[token] = sess
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
		MaxAge:   int(sessionLifetime.Seconds()),
	})
	if pendingTOTP {
		http.Redirect(w, r, "/login/totp", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	_, token := s.session(r)
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- overview ---

type overviewStats struct {
	Username      string
	Role          string
	CSRF          string
	Servers       string
	Services      string
	OpenIncidents string
	PendingPlans  string
	Admins        string
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, sess *session) {
	ctx := r.Context()
	stats := overviewStats{Username: sess.Username, Role: sess.Role, CSRF: sess.CSRF}
	counts := []struct {
		dst *string
		sql string
	}{
		{&stats.Servers, `SELECT COUNT(*) FROM servers`},
		{&stats.Services, `SELECT COUNT(*) FROM services`},
		{&stats.OpenIncidents, `SELECT COUNT(*) FROM incidents WHERE resolved_at IS NULL`},
		{&stats.PendingPlans, `SELECT COUNT(*) FROM plans WHERE status = 'pending'`},
		{&stats.Admins, `SELECT COUNT(*) FROM admins`},
	}
	for _, c := range counts {
		var n int
		if err := s.db.QueryRowContext(ctx, c.sql).Scan(&n); err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		*c.dst = strconv.Itoa(n)
	}
	render(ctx, w, http.StatusOK, overviewPage(stats))
}

// --- sessions ---

func newSession(id int64, username, role string, now time.Time) (string, *session, error) {
	token, err := randomHex(32)
	if err != nil {
		return "", nil, err
	}
	csrf, err := randomHex(32)
	if err != nil {
		return "", nil, err
	}
	return token, &session{
		AdminID:  id,
		Username: username,
		Role:     role,
		CSRF:     csrf,
		Expires:  now.Add(sessionLifetime),
	}, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("web: random token: %w", err)
	}
	defer clear(b)
	return hex.EncodeToString(b), nil
}

func (s *Server) session(r *http.Request) (*session, string) {
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return nil, ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[cookie.Value]
	if !ok {
		return nil, ""
	}
	if s.now().After(sess.Expires) {
		delete(s.sessions, cookie.Value)
		return nil, ""
	}
	return sess, cookie.Value
}

// canOperate reports whether the role may investigate, approve or execute.
func canOperate(role string) bool { return role == "owner" || role == "operator" }

// canAdminister reports whether the role may change configuration.
func canAdminister(role string) bool { return role == "owner" }

// requireOperate is requireSession plus the operate role check.
func (s *Server) requireOperate(next func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return s.requireSession(func(w http.ResponseWriter, r *http.Request, sess *session) {
		if !canOperate(sess.Role) {
			http.Error(w, "your role cannot perform this action", http.StatusForbidden)
			return
		}
		next(w, r, sess)
	})
}

// requireAdmin is requireSession plus the owner role check.
func (s *Server) requireAdmin(next func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return s.requireSession(func(w http.ResponseWriter, r *http.Request, sess *session) {
		if !canAdminister(sess.Role) {
			http.Error(w, "your role cannot perform this action", http.StatusForbidden)
			return
		}
		next(w, r, sess)
	})
}

func (s *Server) requireSession(next func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, _ := s.session(r)
		if sess == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if sess.PendingTOTP {
			http.Redirect(w, r, "/login/totp", http.StatusSeeOther)
			return
		}
		next(w, r, sess)
	}
}

// --- helpers ---

// sameOrigin enforces the Origin/Referer check from docs/dashboard.md when a
// browser sends those headers. SameSite=Strict cookies cover the rest.
func sameOrigin(r *http.Request) bool {
	for _, header := range []string{"Origin", "Referer"} {
		value := r.Header.Get(header)
		if value == "" {
			continue
		}
		return strings.HasPrefix(value, "http://"+r.Host) ||
			strings.HasPrefix(value, "https://"+r.Host)
	}
	return true
}

// auditLogin records a web login attempt. It never stores the password.
func (s *Server) auditLogin(r *http.Request, username string, success bool) error {
	action := "auth.login"
	if !success {
		action = "auth.login_failed"
	}
	_, err := store.AppendAudit(r.Context(), s.db, store.AuditEntry{
		Actor: username, Action: action, Target: username, Detail: `{"via":"web"}`,
	})
	return err
}

func (s *Server) rateLimited(username string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.failures[username]
	if !ok {
		return false
	}
	if s.now().Sub(state.start) > failureWindow {
		delete(s.failures, username)
		return false
	}
	return state.count >= maxLoginFailures
}

func (s *Server) recordFailure(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.failures[username]
	if !ok || s.now().Sub(state.start) > failureWindow {
		s.failures[username] = &failureWindowState{count: 1, start: s.now()}
		return
	}
	state.count++
}

func (s *Server) resetFailures(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.failures, username)
}

// dummyHash is a real Argon2id hash used only to equalize timing when the
// username does not exist. It is computed lazily.
var dummyHash = sync.OnceValue(func() string {
	hash, err := secrets.HashPassword([]byte("dummy-password-for-timing"))
	if err != nil {
		return ""
	}
	return hash
})
