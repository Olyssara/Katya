package web

import (
	"database/sql"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ClayzaAubert/Katya/internal/secrets"
)

func mcpForm(csrf string) url.Values {
	return url.Values{
		"csrf":      {csrf},
		"name":      {"github"},
		"transport": {"http"},
		"target":    {"https://mcp.example.invalid/api"},
		"token":     {"tok-123"},
	}
}

func TestMCPCreateToggleDelete(t *testing.T) {
	mk := testMasterKey(t)
	srv, client, db := newTestServer(t, WithMasterKey(mk))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	resp := post(t, client, srv.URL+"/mcp", mcpForm(csrf))
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create = %d, want 303", resp.StatusCode)
	}

	var (
		id       int64
		secretID sql.NullInt64
		enabled  bool
	)
	if err := db.QueryRow(`SELECT id, secret_id, enabled FROM mcp_servers WHERE name = 'github'`).
		Scan(&id, &secretID, &enabled); err != nil {
		t.Fatalf("read server: %v", err)
	}
	if !secretID.Valid || enabled {
		t.Fatalf("secret = %+v, enabled = %v", secretID, enabled)
	}
	var envelope []byte
	if err := db.QueryRow(`SELECT envelope FROM secrets WHERE id = ?`, secretID.Int64).Scan(&envelope); err != nil {
		t.Fatal(err)
	}
	token, err := secrets.OpenSecret(mk, secrets.SecretID(secretID.Int64), secrets.SecretAAD(secretID.Int64), envelope)
	if err != nil || string(token) != "tok-123" {
		t.Fatalf("token = %q, %v", token, err)
	}

	resp = get(t, client, srv.URL+"/mcp")
	page := body(t, resp)
	if !strings.Contains(page, "github") || !strings.Contains(page, "disabled") {
		t.Fatalf("list = %q", page)
	}

	resp = post(t, client, srv.URL+"/mcp/"+formatInt(id)+"/toggle", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if err := db.QueryRow(`SELECT enabled FROM mcp_servers WHERE id = ?`, id).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Fatal("toggle did not enable the server")
	}

	resp = post(t, client, srv.URL+"/mcp/"+formatInt(id)+"/delete", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	var servers, secretRows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM mcp_servers`).Scan(&servers); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM secrets`).Scan(&secretRows); err != nil {
		t.Fatal(err)
	}
	if servers != 0 || secretRows != 0 {
		t.Fatalf("servers = %d, secrets = %d, want 0", servers, secretRows)
	}
}

func TestMCPRejections(t *testing.T) {
	mk := testMasterKey(t)
	srv, client, _ := newTestServer(t, WithMasterKey(mk))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	tests := []struct {
		name   string
		mutate func(url.Values)
	}{
		{"missing name", func(v url.Values) { v.Set("name", "") }},
		{"missing target", func(v url.Values) { v.Set("target", "") }},
		{"bad transport", func(v url.Values) { v.Set("transport", "carrier-pigeon") }},
		{"http target is not a URL", func(v url.Values) { v.Set("target", "not a url") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			form := mcpForm(csrf)
			tt.mutate(form)
			resp := post(t, client, srv.URL+"/mcp", form)
			_ = body(t, resp)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
		})
	}

	resp := post(t, client, srv.URL+"/mcp", mcpForm(csrf))
	_ = body(t, resp)
	resp = post(t, client, srv.URL+"/mcp", mcpForm(csrf))
	_ = body(t, resp)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate = %d, want 409", resp.StatusCode)
	}

	bad := mcpForm(csrf)
	bad.Set("csrf", "wrong")
	resp = post(t, client, srv.URL+"/mcp", bad)
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad CSRF = %d, want 403", resp.StatusCode)
	}
}
