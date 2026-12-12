package web

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/ClayzaAubert/Katya/internal/approvals"
	"github.com/ClayzaAubert/Katya/internal/llm"
	"github.com/ClayzaAubert/Katya/internal/secrets"
)

// Settings keys shared with the controller (see docs/database.md).
const (
	LLMBaseURLKey    = "llm.base_url"
	LLMModelKey      = "llm.model"
	LLMAPIKeyKey     = "llm.api_key"
	TelegramTokenKey = "telegram.token"
	// LLMFallbacksKey holds a JSON array of additional llm.Provider entries,
	// tried after the primary LLM settings.
	LLMFallbacksKey = "llm.fallbacks"
)

var telegramTokenRE = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

type settingsView struct {
	LLMBaseURL     string
	LLMModel       string
	APIKeyHint     string
	TelegramHint   string
	TelegramChatID string
	TwoPerson      bool
	Fallbacks      []llm.Provider
}

// queryExecer is satisfied by *sql.DB and *sql.Tx.
type queryExecer interface {
	execer
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// loadFallbacks reads the fallback provider list. It must be given the same
// handle the caller writes with: the pool has a single connection, so reading
// from s.db while a transaction is open would block until the transaction ends.
func (s *Server) loadFallbacks(ctx context.Context, q queryExecer) ([]llm.Provider, error) {
	raw, ok, err := s.readSetting(ctx, q, LLMFallbacksKey)
	if err != nil || !ok {
		return nil, err
	}
	var providers []llm.Provider
	if err := json.Unmarshal([]byte(raw), &providers); err != nil {
		return nil, fmt.Errorf("settings: decode fallbacks: %w", err)
	}
	return providers, nil
}

func (s *Server) saveFallbacks(ctx context.Context, q execer, providers []llm.Provider) error {
	raw, err := json.Marshal(providers)
	if err != nil {
		return fmt.Errorf("settings: encode fallbacks: %w", err)
	}
	return s.writeSetting(ctx, q, LLMFallbacksKey, string(raw))
}

func (s *Server) readSetting(ctx context.Context, q queryExecer, key string) (string, bool, error) {
	var blob []byte
	err := q.QueryRowContext(ctx, `SELECT value_enc FROM settings WHERE key = ?`, key).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	pt, err := secrets.OpenSecret(s.mk, secrets.SettingID(key), secrets.SettingAAD(key), blob)
	if err != nil {
		return "", false, err
	}
	return string(pt), true, nil
}

// handleAddProvider appends a fallback provider.
func (s *Server) handleAddProvider(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) || subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	if len(s.mk) == 0 {
		http.Error(w, "vault key is not available", http.StatusServiceUnavailable)
		return
	}
	baseURL := strings.TrimSpace(r.FormValue("base_url"))
	model := strings.TrimSpace(r.FormValue("model"))
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		http.Error(w, "base URL must be an absolute http(s) URL", http.StatusBadRequest)
		return
	}
	if model == "" {
		http.Error(w, "model is required", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = tx.Rollback() }()
	providers, err := s.loadFallbacks(ctx, tx)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	providers = append(providers, llm.Provider{
		Name:    strings.TrimSpace(r.FormValue("name")),
		BaseURL: baseURL,
		Model:   model,
		APIKey:  r.FormValue("api_key"),
	})
	if err := s.saveFallbacks(ctx, tx, providers); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

// handleDeleteProvider removes a fallback provider by index.
func (s *Server) handleDeleteProvider(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) || subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	if len(s.mk) == 0 {
		http.Error(w, "vault key is not available", http.StatusServiceUnavailable)
		return
	}
	index, err := strconv.Atoi(r.PathValue("index"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = tx.Rollback() }()
	providers, err := s.loadFallbacks(ctx, tx)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if index < 0 || index >= len(providers) {
		http.NotFound(w, r)
		return
	}
	providers = append(providers[:index], providers[index+1:]...)
	if err := s.saveFallbacks(ctx, tx, providers); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

// execer is satisfied by *sql.DB and *sql.Tx.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *Server) writeSetting(ctx context.Context, q execer, key, value string) error {
	blob, err := secrets.SealSecret(s.mk, secrets.SettingID(key), secrets.SettingAAD(key), []byte(value))
	if err != nil {
		return err
	}
	_, err = q.ExecContext(ctx,
		`INSERT INTO settings(key, value_enc, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value_enc = excluded.value_enc, updated_at = excluded.updated_at`,
		key, blob, s.now().Unix())
	return err
}

func (s *Server) loadSettingsView(ctx context.Context, sess *session) (settingsView, error) {
	var view settingsView
	var err error
	if view.LLMBaseURL, _, err = s.readSetting(ctx, s.db, LLMBaseURLKey); err != nil {
		return view, err
	}
	if view.LLMModel, _, err = s.readSetting(ctx, s.db, LLMModelKey); err != nil {
		return view, err
	}
	view.APIKeyHint = "not configured"
	if _, ok, err := s.readSetting(ctx, s.db, LLMAPIKeyKey); err != nil {
		return view, err
	} else if ok {
		view.APIKeyHint = "[configured]"
	}
	view.TelegramHint = "not configured"
	if _, ok, err := s.readSetting(ctx, s.db, TelegramTokenKey); err != nil {
		return view, err
	} else if ok {
		view.TelegramHint = "[configured]"
	}
	var chatID sql.NullInt64
	if err := s.db.QueryRowContext(ctx,
		`SELECT tg_chat_id FROM admins WHERE id = ?`, sess.AdminID).Scan(&chatID); err != nil {
		return view, err
	}
	if chatID.Valid {
		view.TelegramChatID = strconv.FormatInt(chatID.Int64, 10)
	}
	if value, ok, err := s.readSetting(ctx, s.db, approvals.TwoPersonSetting); err != nil {
		return view, err
	} else if ok {
		view.TwoPerson = value == "true"
	}
	if view.Fallbacks, err = s.loadFallbacks(ctx, s.db); err != nil {
		return view, err
	}
	return view, nil
}

func (s *Server) handleSettingsGet(w http.ResponseWriter, r *http.Request, sess *session) {
	if len(s.mk) == 0 {
		http.Error(w, "vault key is not available", http.StatusServiceUnavailable)
		return
	}
	view, err := s.loadSettingsView(r.Context(), sess)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	render(r.Context(), w, http.StatusOK, settingsPage(view, sess.CSRF, ""))
}

func (s *Server) handleSettingsPost(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if len(s.mk) == 0 {
		http.Error(w, "vault key is not available", http.StatusServiceUnavailable)
		return
	}

	fail := func(message string) {
		view, err := s.loadSettingsView(r.Context(), sess)
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		render(r.Context(), w, http.StatusBadRequest, settingsPage(view, sess.CSRF, message))
	}

	baseURL := strings.TrimSpace(r.FormValue("llm_base_url"))
	if baseURL != "" {
		parsed, err := url.Parse(baseURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			fail("LLM base URL must be an absolute http(s) URL.")
			return
		}
	}
	token := strings.TrimSpace(r.FormValue("telegram_token"))
	if token != "" && !telegramTokenRE.MatchString(token) {
		fail("Telegram bot token looks wrong (expected 123456:ABC...).")
		return
	}
	chatIDRaw := strings.TrimSpace(r.FormValue("telegram_chat_id"))
	var chatID int64
	if chatIDRaw != "" {
		n, err := strconv.ParseInt(chatIDRaw, 10, 64)
		if err != nil {
			fail("Telegram chat ID must be a number.")
			return
		}
		chatID = n
	}

	ctx := r.Context()
	// One transaction: a dropped request must not leave half the settings
	// updated (which is exactly what an interrupted POST would do).
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	values := map[string]string{
		LLMBaseURLKey:    baseURL,
		LLMModelKey:      strings.TrimSpace(r.FormValue("llm_model")),
		LLMAPIKeyKey:     r.FormValue("llm_api_key"),
		TelegramTokenKey: token,
	}
	for key, value := range values {
		if value == "" {
			continue // empty keeps the stored value
		}
		if err := s.writeSetting(ctx, tx, key, value); err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
	}
	if chatIDRaw != "" {
		if _, err := tx.ExecContext(ctx,
			`UPDATE admins SET tg_chat_id = ? WHERE id = ?`, chatID, sess.AdminID); err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
	}
	twoPerson := "false"
	if r.FormValue("two_person") == "yes" {
		twoPerson = "true"
	}
	if err := s.writeSetting(ctx, tx, approvals.TwoPersonSetting, twoPerson); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}
