package mcpx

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
)

type seenRequest struct {
	method    string
	auth      string
	accept    string
	sessionID string
}

func TestHTTPTransportJSONAndSSE(t *testing.T) {
	var (
		mu   sync.Mutex
		seen []seenRequest
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, seenRequest{
			method:    r.Method,
			auth:      r.Header.Get("Authorization"),
			accept:    r.Header.Get("Accept"),
			sessionID: r.Header.Get("Mcp-Session-Id"),
		})
		mu.Unlock()

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		id, _ := json.Marshal(req["id"])

		switch req["method"] {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-1")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"fake","version":"1"}}}`, id)
		case "tools/list":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"echo"}]}}`, id)
		case "tools/call":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w,
				"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"hi\"}]}}\n\n", id)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, id)
		}
	}))
	defer server.Close()

	transport := &HTTPTransport{URL: server.URL, Token: "tok", HTTP: server.Client()}
	conn := New(transport)
	if _, err := conn.Initialize(context.Background()); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if _, err := conn.ListTools(context.Background()); err != nil {
		t.Fatalf("list: %v", err)
	}
	result, err := conn.CallTool(context.Background(), "echo", json.RawMessage(`{"x":1}`))
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if len(result.Content) != 1 || result.Content[0].Text != "hi" {
		t.Fatalf("result = %+v", result)
	}

	mu.Lock()
	if len(seen) < 4 {
		t.Fatalf("saw %d requests, want at least 4", len(seen))
	}
	for _, s := range seen {
		if s.auth != "Bearer tok" {
			t.Fatalf("missing bearer token: %+v", s)
		}
		if !strings.Contains(s.accept, "text/event-stream") {
			t.Fatalf("missing SSE accept: %+v", s)
		}
	}
	if seen[0].sessionID != "" || seen[1].sessionID != "sess-1" {
		t.Fatalf("session header not propagated: %+v", seen[:2])
	}
	mu.Unlock()

	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestHTTPTransportErrors(t *testing.T) {
	if _, err := (&HTTPTransport{}).Request(context.Background(), "initialize", nil); err == nil {
		t.Fatal("expected an empty URL to fail")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	transport := &HTTPTransport{URL: server.URL, HTTP: server.Client()}
	if _, err := transport.Request(context.Background(), "initialize", nil); err == nil {
		t.Fatal("expected HTTP 500 to fail")
	}
	if err := transport.Close(); err != nil {
		t.Fatalf("close without session: %v", err)
	}
}

func TestSplitSSE(t *testing.T) {
	raw := []byte("event: message\ndata: {\"a\":1}\n\ndata: {\"b\":2}\n\n")
	parts := splitSSE(raw)
	if len(parts) != 2 || string(parts[0]) != `{"a":1}` || string(parts[1]) != `{"b":2}` {
		t.Fatalf("parts = %q", parts)
	}
	if parts := splitSSE([]byte(`{"plain":true}`)); len(parts) != 1 || string(parts[0]) != `{"plain":true}` {
		t.Fatalf("plain JSON = %q", parts)
	}
}
