package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/ClayzaAubert/Katya/internal/mcpx"
	"github.com/ClayzaAubert/Katya/internal/policy"
)

type fakeMCPTransport struct {
	responses map[string]json.RawMessage
	closed    bool
}

func (f *fakeMCPTransport) Request(_ context.Context, method string, _ any) (json.RawMessage, error) {
	if raw, ok := f.responses[method]; ok {
		return raw, nil
	}
	return nil, fmt.Errorf("unexpected MCP method %s", method)
}

func (f *fakeMCPTransport) Notify(_ context.Context, _ string, _ any) error { return nil }
func (f *fakeMCPTransport) Close() error {
	f.closed = true
	return nil
}

func TestConnectMCP(t *testing.T) {
	fixture := setupInvestigation(t, nil)
	db, mk := fixture.deps.DB, fixture.deps.MK
	tokenID := sealSecret(t, db, mk, "mcp_env", []byte("tok-123"))
	if _, err := db.Exec(
		`INSERT INTO mcp_servers(name, transport, target, secret_id, tool_tiers_json, enabled)
		 VALUES ('srv', 'http', 'https://mcp.example.invalid', ?, '{"echo":"T0","bad":"T9"}', 1)`, tokenID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(
		`INSERT INTO mcp_servers(name, transport, target, tool_tiers_json, enabled)
		 VALUES ('off', 'stdio', '/bin/false', '{}', 0)`); err != nil {
		t.Fatal(err)
	}

	transport := &fakeMCPTransport{responses: map[string]json.RawMessage{
		"initialize": json.RawMessage(`{"protocolVersion":"2025-06-18","serverInfo":{"name":"fake","version":"1"}}`),
		"tools/list": json.RawMessage(`{"tools":[{"name":"echo","description":"Echo"}]}`),
		"tools/call": json.RawMessage(`{"content":[{"type":"text","text":"hello"},{"type":"text","text":"world"}]}`),
	}}
	var gotToken string
	factory := func(_ context.Context, row mcpServerRow, token string) (mcpx.Transport, error) {
		if row.Name != "srv" {
			t.Fatalf("factory called for %q", row.Name)
		}
		gotToken = token
		return transport, nil
	}

	registrations, closeAll, err := connectMCP(context.Background(), db, mk, factory)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if gotToken != "tok-123" {
		t.Fatalf("token = %q, want the decrypted secret", gotToken)
	}
	if len(registrations) != 1 {
		t.Fatalf("registrations = %+v, want 1 (disabled server skipped)", registrations)
	}
	registration := registrations[0]
	if registration.Server != "srv" || len(registration.Tools) != 1 || registration.Tools[0].Name != "echo" {
		t.Fatalf("registration = %+v", registration)
	}
	if tier, ok := registration.Tiers["mcp.srv.echo"]; !ok || tier != policy.TierT0 {
		t.Fatalf("tiers = %v", registration.Tiers)
	}
	if _, ok := registration.Tiers["mcp.srv.bad"]; ok {
		t.Fatalf("an invalid tier must be dropped: %v", registration.Tiers)
	}

	out, err := registration.Caller.CallTool(context.Background(), "echo", json.RawMessage(`{"x":1}`))
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if out != "hello\nworld" {
		t.Fatalf("output = %q", out)
	}

	closeAll()
	if !transport.closed {
		t.Fatal("close did not close the MCP connection")
	}
}

func TestParseToolTiers(t *testing.T) {
	tiers := parseToolTiers("srv", `{"echo":"T0","restart":"T2","bad":"T9"}`)
	if tiers["mcp.srv.echo"] != policy.TierT0 || tiers["mcp.srv.restart"] != policy.TierT2 {
		t.Fatalf("tiers = %v", tiers)
	}
	if _, ok := tiers["mcp.srv.bad"]; ok {
		t.Fatalf("invalid tier kept: %v", tiers)
	}
	if got := parseToolTiers("srv", "not json"); got != nil {
		t.Fatalf("invalid JSON = %v, want nil", got)
	}
}
