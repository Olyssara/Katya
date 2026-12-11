package controller

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/ClayzaAubert/Katya/internal/approvals"
	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/secrets"
	"github.com/ClayzaAubert/Katya/internal/telegram"
)

// telegramApprover records hash-bound decisions from Telegram callbacks.
type telegramApprover struct {
	db       *sql.DB
	identity *pqcrypto.Identity
	mk       []byte // unlocks the two-person setting
	now      func() time.Time
}

// HandleCallback implements telegram.Handler.
func (h telegramApprover) HandleCallback(ctx context.Context, _, userID int64, data string) (string, error) {
	action, planID, hash8, err := telegram.ParseCallback(data)
	if err != nil {
		return "invalid request", err
	}
	var hash string
	err = h.db.QueryRowContext(ctx, `SELECT hash FROM plans WHERE id = ?`, planID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "plan not found", nil
	}
	if err != nil {
		return "error", err
	}
	if len(hash) < 8 || !strings.HasPrefix(hash, hash8) {
		return "plan changed or expired", nil
	}

	switch action {
	case "approve", "reject":
		_, _, outcome, err := approvals.Accept(ctx, h.db, h.identity, h.mk, approvals.Input{
			PlanID:   planID,
			Decision: action,
			Via:      "telegram",
			Actor:    fmt.Sprintf("tg:%d", userID),
			Now:      h.now(),
		})
		if errors.Is(err, approvals.ErrConflict) {
			return err.Error(), nil
		}
		if err != nil {
			return "error", err
		}
		switch outcome {
		case approvals.OutcomeAwaitingSecond:
			return "waiting for a second admin", nil
		case approvals.OutcomeRejected:
			return "rejected", nil
		default:
			return "approved", nil
		}
	case "ask":
		return "Ask is not available yet", nil
	default:
		return "invalid request", nil
	}
}

// readOptionalSetting decrypts a setting, reporting whether it exists.
func readOptionalSetting(ctx context.Context, db *sql.DB, mk []byte, key string) (string, bool, error) {
	var blob []byte
	err := db.QueryRowContext(ctx, `SELECT value_enc FROM settings WHERE key = ?`, key).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("controller: setting %q: %w", key, err)
	}
	pt, err := secrets.OpenSecret(mk, secrets.SettingID(key), secrets.SettingAAD(key), blob)
	if err != nil {
		return "", false, fmt.Errorf("controller: decrypt setting %q: %w", key, err)
	}
	return string(pt), true, nil
}

func telegramChats(ctx context.Context, db *sql.DB) (map[int64]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT tg_chat_id FROM admins WHERE tg_chat_id IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("controller: telegram chats: %w", err)
	}
	defer func() { _ = rows.Close() }()
	allowed := make(map[int64]bool)
	for rows.Next() {
		var chatID int64
		if err := rows.Scan(&chatID); err != nil {
			return nil, fmt.Errorf("controller: telegram chats: %w", err)
		}
		allowed[chatID] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("controller: telegram chats: %w", err)
	}
	return allowed, nil
}

// telegramNotifier sends pending plans to every allowlisted chat.
type telegramNotifier struct {
	bot   *telegram.Client
	chats []int64
}

// NotifyPlan implements PlanNotifier.
func (n *telegramNotifier) NotifyPlan(ctx context.Context, planID, hash, server, unit, rootCause string, expiresAt int64) error {
	hash8 := hash
	if len(hash8) > 8 {
		hash8 = hash8[:8]
	}
	text := telegram.PlanMessage(planID, hash8, server, unit, rootCause, time.Unix(expiresAt, 0))
	keyboard := telegram.PlanKeyboard(planID, hash8)
	for _, chatID := range n.chats {
		if _, err := n.bot.SendMessage(ctx, chatID, text, keyboard); err != nil {
			return fmt.Errorf("telegram: notify chat %d: %w", chatID, err)
		}
	}
	return nil
}

// telegramWebhook receives Bot API updates over HTTP. The secret token header
// is verified before anything is parsed.
type telegramWebhook struct {
	bot      *telegram.Client
	approver telegramApprover
	allowed  map[int64]bool
	secret   string
}

// ServeHTTP implements the Telegram webhook endpoint.
func (h *telegramWebhook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare(
		[]byte(r.Header.Get("X-Telegram-Bot-Api-Secret-Token")), []byte(h.secret)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, telegram.MaxUpdateBytes+1))
	if err != nil || len(data) > telegram.MaxUpdateBytes {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	update, err := telegram.ParseUpdate(data)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := h.bot.HandleUpdate(r.Context(), h.allowed, h.approver, update); err != nil {
		slog.Warn("telegram update failed", "error", err)
	}
	w.WriteHeader(http.StatusOK)
}

// startTelegram returns a plan notifier when Telegram is configured. It
// starts long polling unless a webhook secret exists, in which case the
// returned webhook must be mounted on the HTTP mux instead.
func startTelegram(ctx context.Context, db *sql.DB, mk []byte, identity *pqcrypto.Identity) (*telegramNotifier, *telegramWebhook, error) {
	if identity == nil {
		return nil, nil, nil
	}
	token, ok, err := readOptionalSetting(ctx, db, mk, "telegram.token")
	if err != nil || !ok {
		return nil, nil, err
	}
	allowed, err := telegramChats(ctx, db)
	if err != nil {
		return nil, nil, err
	}
	if len(allowed) == 0 {
		return nil, nil, nil
	}
	bot := telegram.New(token)
	approver := telegramApprover{db: db, identity: identity, mk: mk, now: time.Now}
	chats := make([]int64, 0, len(allowed))
	for chatID := range allowed {
		chats = append(chats, chatID)
	}
	sort.Slice(chats, func(i, j int) bool { return chats[i] < chats[j] })
	notifier := &telegramNotifier{bot: bot, chats: chats}

	secret, hasSecret, err := readOptionalSetting(ctx, db, mk, "telegram.webhook_secret")
	if err != nil {
		return nil, nil, err
	}
	if hasSecret {
		slog.Info("telegram webhook mode configured", "chats", len(chats))
		return notifier, &telegramWebhook{bot: bot, approver: approver, allowed: allowed, secret: secret}, nil
	}
	go func() {
		if err := bot.Poll(ctx, allowed, approver); err != nil {
			slog.Error("telegram polling stopped", "error", err)
		}
	}()
	slog.Info("telegram approval polling started", "chats", len(chats))
	return notifier, nil, nil
}
