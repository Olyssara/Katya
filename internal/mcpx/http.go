package mcpx

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// HTTPTransport speaks the MCP streamable HTTP transport. The token is a
// vault-held bearer token; mTLS can be configured on the http.Client instead.
type HTTPTransport struct {
	URL   string
	Token string
	HTTP  *http.Client

	mu        sync.Mutex
	next      int64
	sessionID string
}

// Request implements Transport.
func (t *HTTPTransport) Request(ctx context.Context, method string, params any) (json.RawMessage, error) {
	t.mu.Lock()
	t.next++
	id := t.next
	t.mu.Unlock()

	raw, err := t.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("mcpx: %s returned an empty body", method)
	}
	wantID := strconv.FormatInt(id, 10)
	// A JSON body is one response; an SSE body may carry several events.
	for _, candidate := range splitSSE(raw) {
		var resp rpcResponse
		if err := json.Unmarshal(candidate, &resp); err != nil {
			return nil, fmt.Errorf("mcpx: decode %s response: %w", method, err)
		}
		if string(resp.ID) != wantID {
			continue
		}
		return resp.check(method)
	}
	return nil, fmt.Errorf("mcpx: %s response for id %d not found", method, id)
}

// Notify implements Transport.
func (t *HTTPTransport) Notify(ctx context.Context, method string, params any) error {
	_, err := t.roundTrip(ctx, rpcNotification{JSONRPC: "2.0", Method: method, Params: params})
	return err
}

func (t *HTTPTransport) roundTrip(ctx context.Context, body any) ([]byte, error) {
	if t.URL == "" {
		return nil, fmt.Errorf("mcpx: empty MCP URL")
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("mcpx: encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("mcpx: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	t.mu.Lock()
	sessionID := t.sessionID
	t.mu.Unlock()
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}

	client := t.HTTP
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mcpx: HTTP request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		t.mu.Lock()
		t.sessionID = sid
		t.mu.Unlock()
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMessageBytes+1))
	if err != nil {
		return nil, fmt.Errorf("mcpx: read response: %w", err)
	}
	if len(raw) > maxMessageBytes {
		return nil, fmt.Errorf("mcpx: response exceeds %d bytes", maxMessageBytes)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("mcpx: server returned HTTP %d", resp.StatusCode)
	}
	return raw, nil
}

// Close releases any server-side state.
func (t *HTTPTransport) Close() error {
	t.mu.Lock()
	sessionID := t.sessionID
	t.sessionID = ""
	t.mu.Unlock()
	if sessionID == "" || t.URL == "" {
		return nil
	}
	req, err := http.NewRequest(http.MethodDelete, t.URL, nil)
	if err != nil {
		return fmt.Errorf("mcpx: build close request: %w", err)
	}
	req.Header.Set("Mcp-Session-Id", sessionID)
	client := t.HTTP
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("mcpx: close session: %w", err)
	}
	_ = resp.Body.Close()
	return nil
}

// splitSSE returns the JSON payloads of an SSE body, or the body itself when
// it is plain JSON.
func splitSSE(raw []byte) [][]byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] == '{' {
		return [][]byte{trimmed}
	}
	var (
		out     [][]byte
		current []string
	)
	flush := func() {
		if len(current) > 0 {
			out = append(out, []byte(strings.Join(current, "\n")))
			current = nil
		}
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64<<10), maxMessageBytes)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "data:"):
			current = append(current, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	flush()
	return out
}
