package telegram

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeAPI struct {
	mu       sync.Mutex
	requests map[string][]map[string]any
	updates  [][]Update // one batch per getUpdates call
	fail     map[string]bool
}

func newFakeAPI(t *testing.T) (*fakeAPI, *Client) {
	t.Helper()
	api := &fakeAPI{requests: map[string][]map[string]any{}, fail: map[string]bool{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		api.mu.Lock()
		api.requests[method] = append(api.requests[method], payload)
		failing := api.fail[method]
		var result any = true
		if method == "getUpdates" {
			if len(api.updates) > 0 {
				result = api.updates[0]
				api.updates = api.updates[1:]
			} else {
				result = []Update{}
			}
		}
		if method == "sendMessage" {
			result = map[string]any{"message_id": 77, "chat": map[string]any{"id": 1}}
		}
		api.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if failing {
			_, _ = w.Write([]byte(`{"ok":false,"description":"boom"}`))
			return
		}
		raw, _ := json.Marshal(result)
		_, _ = fmt.Fprintf(w, `{"ok":true,"result":%s}`, raw)
	}))
	t.Cleanup(srv.Close)
	client := New("test-token")
	client.BaseURL = srv.URL
	client.HTTP = srv.Client()
	return api, client
}

func (f *fakeAPI) last(t *testing.T, method string) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.requests[method]
	if len(calls) == 0 {
		t.Fatalf("no %s request was recorded", method)
	}
	return calls[len(calls)-1]
}

func TestSendMessage(t *testing.T) {
	api, client := newFakeAPI(t)
	id, err := client.SendMessage(context.Background(), 42, "hello", PlanKeyboard("P1", "9f3a1c7e"))
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if id != 77 {
		t.Fatalf("message id = %d, want 77", id)
	}
	req := api.last(t, "sendMessage")
	if req["chat_id"] != float64(42) || req["text"] != "hello" {
		t.Fatalf("request = %v", req)
	}
	markup, ok := req["reply_markup"].(map[string]any)
	if !ok {
		t.Fatalf("reply_markup missing: %v", req)
	}
	rows := markup["inline_keyboard"].([]any)
	first := rows[0].([]any)[0].(map[string]any)
	if first["callback_data"] != "approve:P1:9f3a1c7e" {
		t.Fatalf("button = %v", first)
	}
}

func TestAPIFailure(t *testing.T) {
	api, client := newFakeAPI(t)
	api.fail["sendMessage"] = true
	if _, err := client.SendMessage(context.Background(), 1, "x", nil); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v, want the API description", err)
	}
	if err := (&Client{}).AnswerCallbackQuery(context.Background(), "id", ""); err == nil {
		t.Fatal("expected an empty token to fail")
	}
}

func TestGetUpdates(t *testing.T) {
	api, client := newFakeAPI(t)
	api.updates = [][]Update{{{ID: 5, CallbackQuery: &CallbackQuery{ID: "cb", Data: "approve:P1:9f3a1c7e"}}}}
	updates, err := client.GetUpdates(context.Background(), 4, 0)
	if err != nil {
		t.Fatalf("get updates: %v", err)
	}
	if len(updates) != 1 || updates[0].ID != 5 || updates[0].CallbackQuery.Data == "" {
		t.Fatalf("updates = %+v", updates)
	}
	if api.last(t, "getUpdates")["offset"] != float64(4) {
		t.Fatalf("offset not sent: %v", api.last(t, "getUpdates"))
	}
}

type recordingHandler struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (h *recordingHandler) HandleCallback(_ context.Context, chatID, userID int64, data string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, fmt.Sprintf("%d/%d/%s", chatID, userID, data))
	return "ok", h.err
}

func TestPollDispatchesOnlyAllowedChats(t *testing.T) {
	api, client := newFakeAPI(t)
	api.updates = [][]Update{{
		{ID: 1, CallbackQuery: &CallbackQuery{ID: "cb1", From: User{ID: 7},
			Message: &Message{Chat: Chat{ID: 100}}, Data: "approve:P1:9f3a1c7e"}},
		{ID: 2, CallbackQuery: &CallbackQuery{ID: "cb2", From: User{ID: 8},
			Message: &Message{Chat: Chat{ID: 666}}, Data: "approve:P2:deadbeef"}},
		{ID: 3},
	}, {}}
	handler := &recordingHandler{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- client.Poll(ctx, map[int64]bool{100: true}, handler) }()

	deadline := time.After(5 * time.Second)
	for {
		handler.mu.Lock()
		n := len(handler.calls)
		handler.mu.Unlock()
		api.mu.Lock()
		answered := len(api.requests["answerCallbackQuery"])
		api.mu.Unlock()
		if n == 1 && answered == 2 {
			break
		}
		select {
		case <-deadline:
			cancel()
			t.Fatalf("timeout: handler calls=%d answers=%d", n, answered)
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("poll: %v", err)
	}
	if len(handler.calls) != 1 || handler.calls[0] != "100/7/approve:P1:9f3a1c7e" {
		t.Fatalf("handler calls = %v", handler.calls)
	}
}

func TestParseUpdate(t *testing.T) {
	update, err := ParseUpdate([]byte(`{"update_id":7,"callback_query":{"id":"cb","from":{"id":1},"message":{"message_id":2,"chat":{"id":100}},"data":"approve:P1:9f3a1c7e"}}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if update.ID != 7 || update.CallbackQuery == nil || update.CallbackQuery.Message.Chat.ID != 100 {
		t.Fatalf("update = %+v", update)
	}
	for _, bad := range [][]byte{nil, []byte("{"), make([]byte, MaxUpdateBytes+1)} {
		if _, err := ParseUpdate(bad); err == nil {
			t.Fatalf("ParseUpdate(%d bytes) unexpectedly succeeded", len(bad))
		}
	}
}

func TestSetAndDeleteWebhook(t *testing.T) {
	api, client := newFakeAPI(t)
	if err := client.SetWebhook(context.Background(), "https://katya.example.invalid/telegram/webhook", "s3cret"); err != nil {
		t.Fatalf("set webhook: %v", err)
	}
	req := api.last(t, "setWebhook")
	if req["url"] != "https://katya.example.invalid/telegram/webhook" || req["secret_token"] != "s3cret" {
		t.Fatalf("setWebhook payload = %v", req)
	}
	if err := client.DeleteWebhook(context.Background()); err != nil {
		t.Fatalf("delete webhook: %v", err)
	}
}

func TestHandleUpdate(t *testing.T) {
	api, client := newFakeAPI(t)
	handler := &recordingHandler{}
	update := Update{ID: 1, CallbackQuery: &CallbackQuery{
		ID: "cb", From: User{ID: 7}, Message: &Message{Chat: Chat{ID: 100}}, Data: "approve",
	}}
	if err := client.HandleUpdate(context.Background(), map[int64]bool{100: true}, handler, update); err != nil {
		t.Fatalf("handle: %v", err)
	}
	if len(handler.calls) != 1 {
		t.Fatalf("handler calls = %v", handler.calls)
	}
	if api.last(t, "answerCallbackQuery")["callback_query_id"] != "cb" {
		t.Fatalf("callback was not answered: %v", api.last(t, "answerCallbackQuery"))
	}

	update.CallbackQuery.Message.Chat.ID = 666
	other := &recordingHandler{}
	if err := client.HandleUpdate(context.Background(), map[int64]bool{100: true}, other, update); err != nil {
		t.Fatalf("handle disallowed: %v", err)
	}
	if len(other.calls) != 0 {
		t.Fatal("a callback from a non-allowlisted chat reached the handler")
	}

	if err := client.HandleUpdate(context.Background(), map[int64]bool{100: true}, handler, Update{ID: 2}); err != nil {
		t.Fatalf("non-callback update: %v", err)
	}
}

func TestParseCallback(t *testing.T) {
	valid := []struct{ data, action string }{
		{"approve:P1:9f3a1c7e", "approve"},
		{"reject:P2:deadbeef", "reject"},
		{"ask:P3:00000000", "ask"},
	}
	for _, v := range valid {
		action, planID, hash8, err := ParseCallback(v.data)
		if err != nil || action != v.action || planID == "" || hash8 == "" {
			t.Fatalf("ParseCallback(%q) = %q %q %q %v", v.data, action, planID, hash8, err)
		}
	}
	invalid := []string{"", "approve", "approve:P1", "approve:P1:XYZ", "nuke:P1:9f3a1c7e", "approve::9f3a1c7e", "approve:P1:9f3a1c7e:extra"}
	for _, data := range invalid {
		if _, _, _, err := ParseCallback(data); err == nil {
			t.Fatalf("ParseCallback(%q) unexpectedly succeeded", data)
		}
	}
}

func TestPlanMessage(t *testing.T) {
	msg := PlanMessage("P-0192", "9f3a1c7e", "server-b", "nginx.service", "vhost error", time.Unix(1765000000, 0))
	for _, want := range []string{"P-0192", "nginx.service", "server-b", "vhost error", "9f3a1c7e"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message %q missing %q", msg, want)
		}
	}
}
