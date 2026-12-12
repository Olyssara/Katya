package web

import (
	"crypto/rand"
	"database/sql"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ClayzaAubert/Katya/internal/approvals"
	"github.com/ClayzaAubert/Katya/internal/secrets"
)

func testMasterKey(t *testing.T) []byte {
	t.Helper()
	mk := make([]byte, 32)
	if _, err := rand.Read(mk); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(mk) })
	return mk
}

func storedSetting(t *testing.T, db *sql.DB, mk []byte, key string) (string, bool) {
	t.Helper()
	var blob []byte
	err := db.QueryRow(`SELECT value_enc FROM settings WHERE key = ?`, key).Scan(&blob)
	if err == sql.ErrNoRows {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	pt, err := secrets.OpenSecret(mk, secrets.SettingID(key), secrets.SettingAAD(key), blob)
	if err != nil {
		t.Fatalf("decrypt %s: %v", key, err)
	}
	return string(pt), true
}

func TestSettingsSaveAndDisplay(t *testing.T) {
	mk := testMasterKey(t)
	srv, client, db := newTestServer(t, WithMasterKey(mk))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	resp := get(t, client, srv.URL+"/settings")
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "LLM and Telegram") {
		t.Fatalf("settings page = %d %q", resp.StatusCode, page)
	}

	resp = post(t, client, srv.URL+"/settings", url.Values{
		"csrf":             {csrf},
		"llm_base_url":     {"http://127.0.0.1:9999/v1"},
		"llm_model":        {"test-model"},
		"llm_api_key":      {"sk-live-secret"},
		"telegram_token":   {"123456:ABCdef_-"},
		"telegram_chat_id": {"987654321"},
	})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save = %d, want 303", resp.StatusCode)
	}

	want := map[string]string{
		LLMBaseURLKey:    "http://127.0.0.1:9999/v1",
		LLMModelKey:      "test-model",
		LLMAPIKeyKey:     "sk-live-secret",
		TelegramTokenKey: "123456:ABCdef_-",
	}
	for key, value := range want {
		if got, ok := storedSetting(t, db, mk, key); !ok || got != value {
			t.Fatalf("%s = %q (ok=%v), want %q", key, got, ok, value)
		}
	}
	var chatID sql.NullInt64
	if err := db.QueryRow(`SELECT tg_chat_id FROM admins`).Scan(&chatID); err != nil {
		t.Fatal(err)
	}
	if !chatID.Valid || chatID.Int64 != 987654321 {
		t.Fatalf("tg_chat_id = %+v", chatID)
	}

	resp = get(t, client, srv.URL+"/settings")
	page = body(t, resp)
	if strings.Contains(page, "sk-live-secret") || strings.Contains(page, "123456:ABCdef_-") {
		t.Fatal("a stored secret was rendered back to the browser")
	}
	if !strings.Contains(page, "[configured]") {
		t.Fatalf("configured hints missing: %q", page)
	}
	if !strings.Contains(page, "http://127.0.0.1:9999/v1") || !strings.Contains(page, "test-model") {
		t.Fatalf("non-secret values missing: %q", page)
	}

	resp = post(t, client, srv.URL+"/settings", url.Values{"csrf": {csrf}, "two_person": {"yes"}})
	_ = body(t, resp)
	if got, ok := storedSetting(t, db, mk, approvals.TwoPersonSetting); !ok || got != "true" {
		t.Fatalf("two-person setting = %q (ok=%v), want true", got, ok)
	}

	// Empty secret fields keep the stored values.
	resp = post(t, client, srv.URL+"/settings", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("empty save = %d, want 303", resp.StatusCode)
	}
	if got, _ := storedSetting(t, db, mk, LLMAPIKeyKey); got != "sk-live-secret" {
		t.Fatalf("api key was changed by an empty form: %q", got)
	}
	if got, _ := storedSetting(t, db, mk, TelegramTokenKey); got != "123456:ABCdef_-" {
		t.Fatalf("telegram token was changed by an empty form: %q", got)
	}
	if got, _ := storedSetting(t, db, mk, approvals.TwoPersonSetting); got != "false" {
		t.Fatalf("unchecked two-person = %q, want false", got)
	}
}

func TestSettingsFallbackProviders(t *testing.T) {
	mk := testMasterKey(t)
	srv, client, db := newTestServer(t, WithMasterKey(mk))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	// The write transaction must not read from the pool: one connection only.
	for _, model := range []string{"model-a", "model-b"} {
		resp := post(t, client, srv.URL+"/settings/provider", url.Values{
			"csrf": {csrf}, "name": {"backup"}, "base_url": {"http://llm.example.invalid/v1"},
			"model": {model}, "api_key": {"sk-fallback-secret"},
		})
		_ = body(t, resp)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("add %s = %d, want 303", model, resp.StatusCode)
		}
	}
	if got, ok := storedSetting(t, db, mk, LLMFallbacksKey); !ok || !strings.Contains(got, "model-b") {
		t.Fatalf("fallbacks = %q (ok=%v)", got, ok)
	}

	page := body(t, get(t, client, srv.URL+"/settings"))
	if !strings.Contains(page, "model-a") || !strings.Contains(page, "model-b") || !strings.Contains(page, "[configured]") {
		t.Fatalf("fallback list missing from settings page: %q", page)
	}
	if strings.Contains(page, "sk-fallback-secret") {
		t.Fatal("a fallback API key was rendered back to the browser")
	}

	resp := post(t, client, srv.URL+"/settings/provider/0/delete", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete = %d, want 303", resp.StatusCode)
	}
	if got, _ := storedSetting(t, db, mk, LLMFallbacksKey); strings.Contains(got, "model-a") || !strings.Contains(got, "model-b") {
		t.Fatalf("after delete fallbacks = %q", got)
	}
	resp = post(t, client, srv.URL+"/settings/provider/5/delete", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("delete out of range = %d, want 404", resp.StatusCode)
	}
}

func TestSettingsRejections(t *testing.T) {
	mk := testMasterKey(t)
	srv, client, db := newTestServer(t, WithMasterKey(mk))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	tests := []struct {
		name string
		form url.Values
	}{
		{"relative base url", url.Values{"csrf": {csrf}, "llm_base_url": {"/v1"}}},
		{"non-http base url", url.Values{"csrf": {csrf}, "llm_base_url": {"ftp://example.invalid"}}},
		{"bad telegram token", url.Values{"csrf": {csrf}, "telegram_token": {"not-a-token"}}},
		{"bad chat id", url.Values{"csrf": {csrf}, "telegram_chat_id": {"abc"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := post(t, client, srv.URL+"/settings", tt.form)
			_ = body(t, resp)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
		})
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM settings`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("invalid submissions wrote %d settings", count)
	}

	resp := post(t, client, srv.URL+"/settings", url.Values{"csrf": {"wrong"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad CSRF = %d, want 403", resp.StatusCode)
	}

	t.Run("without master key", func(t *testing.T) {
		srv2, client2, _ := newTestServer(t)
		loginAsAdmin(t, srv2, client2)
		resp := get(t, client2, srv2.URL+"/settings")
		_ = body(t, resp)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}
	})

	t.Run("anonymous", func(t *testing.T) {
		anonymous := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		resp := get(t, anonymous, srv.URL+"/settings")
		_ = body(t, resp)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("status = %d, want redirect", resp.StatusCode)
		}
	})
}
