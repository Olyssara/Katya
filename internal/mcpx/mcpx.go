// Package mcpx is a minimal MCP client (JSON-RPC 2.0) over stdio or
// streamable HTTP. Tool output is untrusted data. See docs/agent.md §8.
package mcpx

import (
	"context"
	"encoding/json"
	"fmt"
)

// ProtocolVersion is advertised on initialize; the server may negotiate
// another one, which is recorded in ServerInfo.
const ProtocolVersion = "2025-06-18"

const maxMessageBytes = 4 << 20

// Tool is one remote MCP tool.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// ServerInfo is the result of initialize.
type ServerInfo struct {
	Name            string
	Version         string
	ProtocolVersion string
}

// Content is one item of a tool result.
type Content struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// Result is a tools/call result.
type Result struct {
	Content []Content `json:"content"`
	IsError bool      `json:"isError"`
}

// Transport is a JSON-RPC transport. Request must return the result of the
// response matching its own id, skipping notifications and unrelated ids.
type Transport interface {
	Request(ctx context.Context, method string, params any) (json.RawMessage, error)
	Notify(ctx context.Context, method string, params any) error
	Close() error
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

func (r rpcResponse) check(method string) (json.RawMessage, error) {
	if r.Error != nil {
		return nil, fmt.Errorf("mcpx: %s: %s (code %d)", method, r.Error.Message, r.Error.Code)
	}
	if len(r.Result) == 0 {
		return nil, fmt.Errorf("mcpx: %s returned no result", method)
	}
	return r.Result, nil
}

// Conn is an initialized MCP connection.
type Conn struct {
	transport Transport
}

// New wraps a transport.
func New(transport Transport) *Conn {
	return &Conn{transport: transport}
}

// Close closes the underlying transport.
func (c *Conn) Close() error {
	return c.transport.Close()
}

// Initialize performs the MCP handshake and sends the initialized notification.
func (c *Conn) Initialize(ctx context.Context) (ServerInfo, error) {
	raw, err := c.transport.Request(ctx, "initialize", map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "katya-controller", "version": "0.1.0"},
	})
	if err != nil {
		return ServerInfo{}, err
	}
	var payload struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ServerInfo{}, fmt.Errorf("mcpx: decode initialize: %w", err)
	}
	if err := c.transport.Notify(ctx, "notifications/initialized", nil); err != nil {
		return ServerInfo{}, err
	}
	return ServerInfo{
		Name:            payload.ServerInfo.Name,
		Version:         payload.ServerInfo.Version,
		ProtocolVersion: payload.ProtocolVersion,
	}, nil
}

// ListTools returns the server's tools.
func (c *Conn) ListTools(ctx context.Context) ([]Tool, error) {
	raw, err := c.transport.Request(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var payload struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("mcpx: decode tools/list: %w", err)
	}
	return payload.Tools, nil
}

// CallTool invokes a tool.
func (c *Conn) CallTool(ctx context.Context, name string, args json.RawMessage) (Result, error) {
	if name == "" {
		return Result{}, fmt.Errorf("mcpx: empty tool name")
	}
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	raw, err := c.transport.Request(ctx, "tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	})
	if err != nil {
		return Result{}, err
	}
	var result Result
	if err := json.Unmarshal(raw, &result); err != nil {
		return Result{}, fmt.Errorf("mcpx: decode tools/call: %w", err)
	}
	return result, nil
}
