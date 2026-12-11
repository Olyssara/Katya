// Package telegram is a minimal Telegram Bot API client and callback loop.
// Approvals from chat are hash-bound; see docs/telegram.md.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	defaultBaseURL   = "https://api.telegram.org"
	defaultTimeout   = 70 * time.Second
	maxResponseBytes = 4 << 20
)

// Client calls the Bot API.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// New creates a client against the public Bot API.
func New(token string) *Client {
	return &Client{
		BaseURL: defaultBaseURL,
		Token:   token,
		HTTP:    &http.Client{Timeout: defaultTimeout},
	}
}

// User is a Telegram user.
type User struct {
	ID int64 `json:"id"`
}

// Chat is a Telegram chat.
type Chat struct {
	ID int64 `json:"id"`
}

// Message is the subset of a Telegram message we use.
type Message struct {
	MessageID int64 `json:"message_id"`
	Chat      Chat  `json:"chat"`
}

// CallbackQuery is an inline button press.
type CallbackQuery struct {
	ID      string   `json:"id"`
	From    User     `json:"from"`
	Message *Message `json:"message"`
	Data    string   `json:"data"`
}

// Update is one getUpdates entry.
type Update struct {
	ID            int64          `json:"update_id"`
	CallbackQuery *CallbackQuery `json:"callback_query"`
}

// InlineButton is one keyboard button.
type InlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data,omitempty"`
}

// InlineKeyboard is a grid of buttons.
type InlineKeyboard [][]InlineButton

func (c *Client) call(ctx context.Context, method string, payload, result any) error {
	if c.Token == "" {
		return fmt.Errorf("telegram: empty bot token")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("telegram: encode %s: %w", method, err)
	}
	url := strings.TrimRight(c.BaseURL, "/") + "/bot" + c.Token + "/" + method
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("telegram: build %s: %w", method, err)
	}
	req.Header.Set("Content-Type", "application/json")
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultTimeout}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("telegram: %s: %w", method, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("telegram: read %s: %w", method, err)
	}
	var envelope struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		Description string          `json:"description"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return fmt.Errorf("telegram: decode %s: %w", method, err)
	}
	if !envelope.OK {
		return fmt.Errorf("telegram: %s failed: %s", method, envelope.Description)
	}
	if result != nil && len(envelope.Result) > 0 {
		if err := json.Unmarshal(envelope.Result, result); err != nil {
			return fmt.Errorf("telegram: decode %s result: %w", method, err)
		}
	}
	return nil
}

// SendMessage sends text with an optional inline keyboard and returns the
// message ID.
func (c *Client) SendMessage(ctx context.Context, chatID int64, text string, keyboard InlineKeyboard) (int64, error) {
	payload := map[string]any{"chat_id": chatID, "text": text, "disable_web_page_preview": true}
	if len(keyboard) > 0 {
		payload["reply_markup"] = map[string]any{"inline_keyboard": keyboard}
	}
	var msg Message
	if err := c.call(ctx, "sendMessage", payload, &msg); err != nil {
		return 0, err
	}
	return msg.MessageID, nil
}

// AnswerCallbackQuery acknowledges a button press (stops the spinner).
func (c *Client) AnswerCallbackQuery(ctx context.Context, id, text string) error {
	payload := map[string]any{"callback_query_id": id}
	if text != "" {
		payload["text"] = text
	}
	return c.call(ctx, "answerCallbackQuery", payload, nil)
}

// MaxUpdateBytes caps a webhook body.
const MaxUpdateBytes = 1 << 20

// ParseUpdate decodes one webhook update body.
func ParseUpdate(data []byte) (Update, error) {
	if len(data) == 0 || len(data) > MaxUpdateBytes {
		return Update{}, fmt.Errorf("telegram: update size %d is invalid", len(data))
	}
	var update Update
	if err := json.Unmarshal(data, &update); err != nil {
		return Update{}, fmt.Errorf("telegram: decode update: %w", err)
	}
	return update, nil
}

// SetWebhook registers a webhook URL. secret becomes the
// X-Telegram-Bot-Api-Secret-Token header value.
func (c *Client) SetWebhook(ctx context.Context, webhookURL, secret string) error {
	payload := map[string]any{"url": webhookURL}
	if secret != "" {
		payload["secret_token"] = secret
	}
	return c.call(ctx, "setWebhook", payload, nil)
}

// DeleteWebhook removes the webhook so long polling can resume.
func (c *Client) DeleteWebhook(ctx context.Context) error {
	return c.call(ctx, "deleteWebhook", map[string]any{}, nil)
}

// GetUpdates long-polls for updates after offset.
func (c *Client) GetUpdates(ctx context.Context, offset int64, timeout time.Duration) ([]Update, error) {
	payload := map[string]any{"offset": offset}
	if timeout > 0 {
		payload["timeout"] = int(timeout / time.Second)
	}
	var updates []Update
	if err := c.call(ctx, "getUpdates", payload, &updates); err != nil {
		return nil, err
	}
	return updates, nil
}

// Handler processes a callback from an allowed chat.
type Handler interface {
	HandleCallback(ctx context.Context, chatID, userID int64, data string) (answer string, err error)
}

// Poll dispatches callbacks until ctx is cancelled. Callbacks from chats not
// in allowed are dropped without reaching the handler.
func (c *Client) Poll(ctx context.Context, allowed map[int64]bool, handler Handler) error {
	var offset int64
	for {
		if ctx.Err() != nil {
			return nil
		}
		updates, err := c.GetUpdates(ctx, offset, 50*time.Second)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		for _, update := range updates {
			if update.ID >= offset {
				offset = update.ID + 1
			}
			_ = c.HandleUpdate(ctx, allowed, handler, update)
		}
	}
}

// HandleUpdate processes one update exactly like Poll does: callbacks from
// chats outside allowed never reach the handler.
func (c *Client) HandleUpdate(ctx context.Context, allowed map[int64]bool, handler Handler, update Update) error {
	cb := update.CallbackQuery
	if cb == nil {
		return nil
	}
	if cb.Message == nil || !allowed[cb.Message.Chat.ID] {
		return c.AnswerCallbackQuery(ctx, cb.ID, "")
	}
	answer, err := handler.HandleCallback(ctx, cb.Message.Chat.ID, cb.From.ID, cb.Data)
	if err != nil {
		answer = "error"
	}
	return c.AnswerCallbackQuery(ctx, cb.ID, answer)
}
