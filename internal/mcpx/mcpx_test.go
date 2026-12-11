package mcpx

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

type fakeTransport struct {
	requested []string
	notified  []string
	results   map[string]json.RawMessage
	err       error
}

func (f *fakeTransport) Request(_ context.Context, method string, _ any) (json.RawMessage, error) {
	f.requested = append(f.requested, method)
	if f.err != nil {
		return nil, f.err
	}
	return f.results[method], nil
}

func (f *fakeTransport) Notify(_ context.Context, method string, _ any) error {
	f.notified = append(f.notified, method)
	return nil
}

func (f *fakeTransport) Close() error { return nil }

func TestInitialize(t *testing.T) {
	transport := &fakeTransport{results: map[string]json.RawMessage{
		"initialize": json.RawMessage(`{"protocolVersion":"2025-06-18","serverInfo":{"name":"fake","version":"1.2"}}`),
	}}
	conn := New(transport)
	info, err := conn.Initialize(context.Background())
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if info.Name != "fake" || info.Version != "1.2" || info.ProtocolVersion != "2025-06-18" {
		t.Fatalf("info = %+v", info)
	}
	if len(transport.notified) != 1 || transport.notified[0] != "notifications/initialized" {
		t.Fatalf("notifications = %v", transport.notified)
	}
}

func TestListToolsAndCallTool(t *testing.T) {
	transport := &fakeTransport{results: map[string]json.RawMessage{
		"tools/list": json.RawMessage(`{"tools":[{"name":"echo","description":"Echo","inputSchema":{"type":"object"}}]}`),
		"tools/call": json.RawMessage(`{"content":[{"type":"text","text":"hi"}],"isError":false}`),
	}}
	conn := New(transport)
	tools, err := conn.ListTools(context.Background())
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(tools) != 1 || tools[0].Name != "echo" || string(tools[0].InputSchema) != `{"type":"object"}` {
		t.Fatalf("tools = %+v", tools)
	}

	result, err := conn.CallTool(context.Background(), "echo", nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if len(result.Content) != 1 || result.Content[0].Text != "hi" || result.IsError {
		t.Fatalf("result = %+v", result)
	}
	if _, err := conn.CallTool(context.Background(), "", nil); err == nil {
		t.Fatal("expected an empty tool name to fail")
	}
}

func TestTransportErrorPropagates(t *testing.T) {
	conn := New(&fakeTransport{err: fmt.Errorf("boom")})
	if _, err := conn.ListTools(context.Background()); err == nil {
		t.Fatal("expected the transport error")
	}
	if _, err := conn.CallTool(context.Background(), "echo", nil); err == nil {
		t.Fatal("expected the transport error")
	}
}
