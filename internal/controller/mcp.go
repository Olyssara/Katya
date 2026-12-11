package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/ClayzaAubert/Katya/internal/mcpx"
	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/tools"
)

// MCPRegistration is one connected MCP server exposed to the agent.
type MCPRegistration struct {
	Server string
	Tools  []mcpx.Tool
	Caller tools.MCPCaller
	// Tiers maps full tool names (mcp.<server>.<tool>) to admin tiers.
	Tiers map[string]policy.Tier
}

type mcpCaller struct {
	conn *mcpx.Conn
}

// CallTool joins the text content of a tool result. MCP output is untrusted.
func (c mcpCaller) CallTool(ctx context.Context, name string, args json.RawMessage) (string, error) {
	result, err := c.conn.CallTool(ctx, name, args)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, item := range result.Content {
		if item.Type != "text" || item.Text == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(item.Text)
	}
	if result.IsError {
		return "", fmt.Errorf("MCP tool %s reported an error: %s", name, b.String())
	}
	return b.String(), nil
}

type mcpServerRow struct {
	ID        int64
	Name      string
	Transport string
	Target    string
	SecretID  sql.NullInt64
	ToolTiers string
}

// mcpTransportFactory builds a transport for one row (test seam).
type mcpTransportFactory func(ctx context.Context, row mcpServerRow, token string) (mcpx.Transport, error)

// connectMCP initializes every enabled MCP server. A server that fails to
// connect is logged and skipped; the returned close function shuts down the
// ones that did.
func connectMCP(ctx context.Context, db *sql.DB, mk []byte, factory mcpTransportFactory) ([]MCPRegistration, func(), error) {
	if factory == nil {
		factory = defaultMCPTransport
	}
	rows, err := db.QueryContext(ctx,
		`SELECT id, name, transport, target, secret_id, tool_tiers_json
		 FROM mcp_servers WHERE enabled = 1 ORDER BY name`)
	if err != nil {
		return nil, nil, fmt.Errorf("controller: list MCP servers: %w", err)
	}
	var configs []mcpServerRow
	for rows.Next() {
		var row mcpServerRow
		if err := rows.Scan(&row.ID, &row.Name, &row.Transport, &row.Target, &row.SecretID, &row.ToolTiers); err != nil {
			_ = rows.Close()
			return nil, nil, fmt.Errorf("controller: scan MCP server: %w", err)
		}
		configs = append(configs, row)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, fmt.Errorf("controller: MCP servers: %w", err)
	}
	// Close before querying again: the pool has a single connection.
	_ = rows.Close()

	var (
		registrations []MCPRegistration
		closers       []*mcpx.Conn
	)
	closeAll := func() {
		for _, conn := range closers {
			_ = conn.Close()
		}
	}
	for _, row := range configs {
		var token string
		if row.SecretID.Valid {
			secret, err := readSecret(ctx, db, mk, row.SecretID.Int64)
			if err != nil {
				closeAll()
				return nil, nil, err
			}
			token = string(secret)
			clear(secret)
		}
		transport, err := factory(ctx, row, token)
		if err != nil {
			slog.Warn("MCP server transport failed", "server", row.Name, "error", err)
			continue
		}
		conn := mcpx.New(transport)
		if _, err := conn.Initialize(ctx); err != nil {
			slog.Warn("MCP server initialize failed", "server", row.Name, "error", err)
			_ = conn.Close()
			continue
		}
		available, err := conn.ListTools(ctx)
		if err != nil {
			slog.Warn("MCP server tools/list failed", "server", row.Name, "error", err)
			_ = conn.Close()
			continue
		}
		registrations = append(registrations, MCPRegistration{
			Server: row.Name,
			Tools:  available,
			Caller: mcpCaller{conn: conn},
			Tiers:  parseToolTiers(row.Name, row.ToolTiers),
		})
		closers = append(closers, conn)
	}
	return registrations, closeAll, nil
}

// parseToolTiers converts tool_tiers_json ({"echo":"T0"}) into full-name tiers.
// Invalid entries are ignored, leaving the T1 default.
func parseToolTiers(server, raw string) map[string]policy.Tier {
	var mapped map[string]string
	if err := json.Unmarshal([]byte(raw), &mapped); err != nil {
		return nil
	}
	out := make(map[string]policy.Tier, len(mapped))
	for tool, tierText := range mapped {
		var tier policy.Tier
		if err := tier.UnmarshalText([]byte(tierText)); err != nil {
			continue
		}
		out["mcp."+server+"."+tool] = tier
	}
	return out
}

// mcpEnv is the allowlisted environment for stdio MCP servers.
func mcpEnv() []string {
	var env []string
	for _, key := range []string{"PATH", "HOME", "SYSTEMROOT", "TEMP", "TMP"} {
		if value := os.Getenv(key); value != "" {
			env = append(env, key+"="+value)
		}
	}
	return env
}

func defaultMCPTransport(ctx context.Context, row mcpServerRow, token string) (mcpx.Transport, error) {
	switch row.Transport {
	case "stdio":
		return mcpx.NewStdio(ctx, row.Target, nil, mcpEnv())
	case "http":
		return &mcpx.HTTPTransport{URL: row.Target, Token: token}, nil
	default:
		return nil, fmt.Errorf("unsupported MCP transport %q", row.Transport)
	}
}
