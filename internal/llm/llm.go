// Package llm is a minimal OpenAI-compatible Chat Completions client with
// tool calling. See docs/agent.md §1.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ClayzaAubert/Katya/internal/policy"
)

// providerDetail bounds and redacts a provider error body for diagnostics.
func providerDetail(data []byte) string {
	const max = 300
	s := strings.TrimSpace(string(data))
	if len(s) > max {
		s = s[:max] + "..."
	}
	return policy.Redact(s)
}

const (
	defaultTimeout     = 120 * time.Second
	defaultMaxResponse = 4 << 20
	maxAttempts        = 3
)

// FunctionCall is a tool invocation requested by the model.
type FunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"` // JSON object, validated by the tool
}

// ToolCall is one requested invocation.
type ToolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type"`
	Function FunctionCall `json:"function"`
}

// Message is one chat message (system, user, assistant or tool). Content is
// always sent, even when empty: some providers reject a missing field.
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

// FunctionDef describes a tool to the model.
type FunctionDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

// Tool wraps a function definition.
type Tool struct {
	Type     string      `json:"type"`
	Function FunctionDef `json:"function"`
}

// Request is one chat completion request.
type Request struct {
	Model    string
	Messages []Message
	Tools    []Tool
}

// Response is the model reply plus token usage.
type Response struct {
	Message          Message
	PromptTokens     int
	CompletionTokens int
}

// Client is the interface the agent consumes.
type Client interface {
	Chat(ctx context.Context, req Request) (Response, error)
}

// HTTPClient calls an OpenAI-compatible endpoint.
type HTTPClient struct {
	BaseURL   string
	APIKey    string
	Model     string
	HTTP        *http.Client
	MaxResponse int64
	Backoff     time.Duration // retry base delay; defaults to 1s
}

type wireRequest struct {
	Model    string    `json:"model"`
	Messages []Message `json:"messages"`
	Tools    []Tool    `json:"tools,omitempty"`
}

type wireResponse struct {
	Choices []struct {
		Message Message `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// Chat sends the request and returns the first choice.
func (c *HTTPClient) Chat(ctx context.Context, req Request) (Response, error) {
	if c.BaseURL == "" {
		return Response{}, fmt.Errorf("llm: empty base URL")
	}
	model := req.Model
	if model == "" {
		model = c.Model
	}
	if model == "" {
		return Response{}, fmt.Errorf("llm: empty model")
	}
	body, err := json.Marshal(wireRequest{Model: model, Messages: req.Messages, Tools: req.Tools})
	if err != nil {
		return Response{}, fmt.Errorf("llm: encode request: %w", err)
	}

	url := strings.TrimRight(c.BaseURL, "/") + "/chat/completions"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return Response{}, fmt.Errorf("llm: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.APIKey)
	}

	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	backoff := c.Backoff
	if backoff <= 0 {
		backoff = time.Second
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 && !sleepCtx(ctx, backoff<<attempt) {
			break
		}
		response, retryable, err := c.doOnce(client, httpReq, c.MaxResponse)
		if err == nil {
			return response, nil
		}
		lastErr = err
		if !retryable {
			break
		}
	}
	return Response{}, lastErr
}

// doOnce performs one attempt. retryable reports whether another could help
// (network hiccup, 429 or 5xx).
func (c *HTTPClient) doOnce(client *http.Client, httpReq *http.Request, maxResponse int64) (Response, bool, error) {
	resp, err := client.Do(httpReq)
	if err != nil {
		return Response{}, httpReq.Context().Err() == nil, fmt.Errorf("llm: request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	limit := maxResponse
	if limit <= 0 {
		limit = defaultMaxResponse
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return Response{}, true, fmt.Errorf("llm: read response: %w", err)
	}
	if int64(len(data)) > limit {
		return Response{}, false, fmt.Errorf("llm: response exceeds %d bytes", limit)
	}
	if resp.StatusCode != http.StatusOK {
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return Response{}, retryable,
			fmt.Errorf("llm: provider returned HTTP %d: %s", resp.StatusCode, providerDetail(data))
	}

	// Some providers append a streaming trailer ("data: [DONE]") even to a
	// plain JSON reply, so decode the first JSON value and ignore the rest.
	var wire wireResponse
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&wire); err != nil {
		return Response{}, false, fmt.Errorf("llm: decode response: %w", err)
	}
	if len(wire.Choices) == 0 {
		return Response{}, false, fmt.Errorf("llm: response has no choices")
	}
	return Response{
		Message:          wire.Choices[0].Message,
		PromptTokens:     wire.Usage.PromptTokens,
		CompletionTokens: wire.Usage.CompletionTokens,
	}, false, nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
