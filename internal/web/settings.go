package web

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/ClayzaAubert/Katya/internal/approvals"
	"github.com/ClayzaAubert/Katya/internal/secrets"
)

// Settings keys shared with the controller (see docs/database.md).
const (
	LLMBaseURLKey    = "llm.base_url"
	LLMModelKey      = "llm.model"
	LLMAPIKeyKey     = "llm.api_key"
	TelegramTokenKey = "telegram.token"
)

var telegramTokenRE = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

type settingsView struct {
	LLMBaseURL     string
	LLMModel       string
	APIKeyHint     string
	TelegramHint   string
	TelegramChatID string
	TwoPerson      bool
}

func (s *Server) readSetting(ctx context.Context, key string) (string, bool, error) {
	var blob []byte
	err := s.db.QueryRowContext(ctx, `SELECT value_enc FROM settings WHERE key = ?`, key).Scan(&blob)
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
	if view.LLMBaseURL, _, err = s.readSetting(ctx, LLMBaseURLKey); err != nil {
		return view, err
	}
	if view.LLMModel, _, err = s.readSetting(ctx, LLMModelKey); err != nil {
		return view, err
	}
	view.APIKeyHint = "not configured"
	if _, ok, err := s.readSetting(ctx, LLMAPIKeyKey); err != nil {
		return view, err
	} else if ok {
		view.APIKeyHint = "[configured]"
	}
	view.TelegramHint = "not configured"
	if _, ok, err := s.readSetting(ctx, TelegramTokenKey); err != nil {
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
	if value, ok, err := s.readSetting(ctx, approvals.TwoPersonSetting); err != nil {
		return view, err
	} else if ok {
		view.TwoPerson = value == "true"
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
