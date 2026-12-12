package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPClientChat(t *testing.T) {
	var gotAuth, gotPath string
	var gotReq wireRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		if err := json.Unmarshal(body, &gotReq); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"choices": [{"message": {"role": "assistant", "content": "",
				"tool_calls": [{"id": "call_1", "type": "function",
					"function": {"name": "unit_status", "arguments": "{\"unit\":\"nginx.service\"}"}}]}}],
			"usage": {"prompt_tokens": 10, "completion_tokens": 5}
		}`))
	}))
	defer srv.Close()

	client := &HTTPClient{BaseURL: srv.URL + "/v1", APIKey: "test-key", Model: "test-model"}
	resp, err := client.Chat(context.Background(), Request{
		Messages: []Message{{Role: "user", Content: "check nginx"}},
		Tools: []Tool{{Type: "function", Function: FunctionDef{
			Name: "unit_status", Parameters: json.RawMessage(`{"type":"object"}`),
		}}},
	})
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if gotAuth != "Bearer test-key" {
		t.Fatalf("auth header = %q", gotAuth)
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotReq.Model != "test-model" || len(gotReq.Messages) != 1 || len(gotReq.Tools) != 1 {
		t.Fatalf("request = %+v", gotReq)
	}
	if len(resp.Message.ToolCalls) != 1 || resp.Message.ToolCalls[0].Function.Name != "unit_status" {
		t.Fatalf("tool calls = %+v", resp.Message.ToolCalls)
	}
	if resp.PromptTokens != 10 || resp.CompletionTokens != 5 {
		t.Fatalf("usage = %d/%d", resp.PromptTokens, resp.CompletionTokens)
	}
}

func TestHTTPClientIgnoresStreamingTrailer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{\"choices\": [{\"message\": {\"role\": \"assistant\", \"content\": \"ok\"}}]}\n\ndata: [DONE]\n"))
	}))
	defer srv.Close()

	client := &HTTPClient{BaseURL: srv.URL + "/v1", Model: "test-model"}
	resp, err := client.Chat(context.Background(), Request{
		Messages: []Message{{Role: "user", Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if resp.Message.Content != "ok" {
		t.Fatalf("content = %q", resp.Message.Content)
	}
}

func TestHTTPClientRetriesTransientErrors(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		if requests < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":503,"message":"busy"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()
	client := &HTTPClient{BaseURL: srv.URL, Model: "m", Backoff: time.Millisecond}
	resp, err := client.Chat(context.Background(), Request{})
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if resp.Message.Content != "ok" || requests != 3 {
		t.Fatalf("content = %q, requests = %d; want ok after 3 attempts", resp.Message.Content, requests)
	}
}

func TestHTTPClientDoesNotRetryClientErrors(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	client := &HTTPClient{BaseURL: srv.URL, Model: "m", Backoff: time.Millisecond}
	if _, err := client.Chat(context.Background(), Request{}); err == nil {
		t.Fatal("expected the 401 to fail")
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want 1 (4xx is not retried)", requests)
	}
}

func TestHTTPClientStopsRetryingOnCancel(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := &HTTPClient{BaseURL: srv.URL, Model: "m", Backoff: time.Hour}
	if _, err := client.Chat(ctx, Request{}); err == nil {
		t.Fatal("expected a cancelled request to fail")
	}
}

func TestHTTPClientRejections(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		max     int64
	}{
		{"http error", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}, 0},
		{"malformed json", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("{"))
		}, 0},
		{"no choices", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"choices":[]}`))
		}, 0},
		{"oversized", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"` + strings.Repeat("x", 200) + `"}}]}`))
		}, 50},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			client := &HTTPClient{BaseURL: srv.URL, Model: "m", MaxResponse: tt.max}
			if _, err := client.Chat(context.Background(), Request{}); err == nil {
				t.Fatal("expected an error")
			}
		})
	}

	t.Run("missing model", func(t *testing.T) {
		if _, err := (&HTTPClient{BaseURL: "http://example.invalid"}).Chat(context.Background(), Request{}); err == nil {
			t.Fatal("expected an error")
		}
	})
	t.Run("missing base url", func(t *testing.T) {
		if _, err := (&HTTPClient{Model: "m"}).Chat(context.Background(), Request{}); err == nil {
			t.Fatal("expected an error")
		}
	})
}
