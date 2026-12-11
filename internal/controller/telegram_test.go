package controller

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/approvals"
	"github.com/ClayzaAubert/Katya/internal/telegram"
)

func TestTelegramNotifierSendsToAllChats(t *testing.T) {
	var (
		mu   sync.Mutex
		sent []map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		mu.Lock()
		sent = append(sent, payload)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
	}))
	defer srv.Close()

	bot := telegram.New("test-token")
	bot.BaseURL = srv.URL
	bot.HTTP = srv.Client()
	notifier := &telegramNotifier{bot: bot, chats: []int64{11, 22}}
	if err := notifier.NotifyPlan(context.Background(), "P1", "9f3a1c7e8b", "server-b",
		"nginx.service", "vhost error", time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatalf("notify: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 2 {
		t.Fatalf("sent %d messages, want 2", len(sent))
	}
	for i, chatID := range []float64{11, 22} {
		if sent[i]["chat_id"] != chatID {
			t.Fatalf("message %d chat = %v, want %v", i, sent[i]["chat_id"], chatID)
		}
		if !strings.Contains(sent[i]["text"].(string), "9f3a1c7e") {
			t.Fatalf("message %d missing hash prefix: %v", i, sent[i]["text"])
		}
	}
}

func TestTelegramApprover(t *testing.T) {
	now := time.Now()
	fixture := setupInvestigation(t, nil)
	db := fixture.deps.DB
	planID, hash := seedPlanRow(t, db, fixture.incidentID, validPlan(now), "pending", false)
	handler := telegramApprover{db: db, identity: fixture.identity, mk: fixture.deps.MK, now: func() time.Time { return now }}
	ctx := context.Background()

	t.Run("hash mismatch is refused", func(t *testing.T) {
		answer, err := handler.HandleCallback(ctx, 100, 42, "approve:"+planID+":deadbeef")
		if err != nil {
			t.Fatalf("callback: %v", err)
		}
		if !strings.Contains(answer, "changed") {
			t.Fatalf("answer = %q", answer)
		}
		var status string
		if err := db.QueryRow(`SELECT status FROM plans WHERE id = ?`, planID).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status != "pending" {
			t.Fatalf("status = %q, want pending", status)
		}
	})

	t.Run("ask changes nothing", func(t *testing.T) {
		answer, err := handler.HandleCallback(ctx, 100, 42, "ask:"+planID+":"+hash[:8])
		if err != nil {
			t.Fatalf("callback: %v", err)
		}
		if !strings.Contains(answer, "not available") {
			t.Fatalf("answer = %q", answer)
		}
	})

	t.Run("approve records a signed decision", func(t *testing.T) {
		answer, err := handler.HandleCallback(ctx, 100, 42, "approve:"+planID+":"+hash[:8])
		if err != nil {
			t.Fatalf("callback: %v", err)
		}
		if answer != "approved" {
			t.Fatalf("answer = %q", answer)
		}
		var (
			planHash, decision, via, actor string
			sig                           []byte
			ts                            int64
		)
		if err := db.QueryRow(`SELECT plan_hash, decision, via, actor, signature, ts FROM approvals WHERE plan_id = ?`, planID,
		).Scan(&planHash, &decision, &via, &actor, &sig, &ts); err != nil {
			t.Fatalf("read approval: %v", err)
		}
		if planHash != hash || decision != "approve" || via != "telegram" || actor != "tg:42" {
			t.Fatalf("approval = %s %s %s %s", planHash, decision, via, actor)
		}
		rec := approvals.Record{PlanID: planID, PlanHash: planHash, Decision: decision, Via: via, Actor: actor, TS: ts}
		if err := approvals.Verify(fixture.identity.Public(), rec, sig); err != nil {
			t.Fatalf("approval signature does not verify: %v", err)
		}
	})

	t.Run("malformed data", func(t *testing.T) {
		if _, err := handler.HandleCallback(ctx, 100, 42, "nuke:P1:deadbeef"); err == nil {
			t.Fatal("expected malformed callback to fail")
		}
	})

	t.Run("unknown plan", func(t *testing.T) {
		answer, err := handler.HandleCallback(ctx, 100, 42, "approve:missing:deadbeef")
		if err != nil {
			t.Fatalf("callback: %v", err)
		}
		if answer != "plan not found" {
			t.Fatalf("answer = %q", answer)
		}
	})
}
