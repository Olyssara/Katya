package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ClayzaAubert/Katya/internal/secrets"
)

const testHostKey = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"

func serverFormValues(csrf string) url.Values {
	return url.Values{
		"csrf":        {csrf},
		"name":        {"server-b"},
		"host":        {"server-b.example.invalid"},
		"port":        {"2222"},
		"ssh_user":    {"katya"},
		"auth_method": {"key"},
		"credential":  {"-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----"},
		"sudo_mode":   {"dedicated"},
		"access_mode": {"full"},
		"host_key_fp": {testHostKey},
	}
}

func TestCreateAndDeleteServer(t *testing.T) {
	mk := testMasterKey(t)
	srv, client, db := newTestServer(t, WithMasterKey(mk))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	resp := get(t, client, srv.URL+"/servers/new")
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Add server") {
		t.Fatalf("form = %d %q", resp.StatusCode, page)
	}

	resp = post(t, client, srv.URL+"/servers", serverFormValues(csrf))
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create = %d, want 303", resp.StatusCode)
	}

	var (
		id       int64
		port     int
		hostKey  string
		secretID int64
	)
	if err := db.QueryRow(`SELECT id, port, host_key_fp, secret_id FROM servers WHERE name = 'server-b'`).
		Scan(&id, &port, &hostKey, &secretID); err != nil {
		t.Fatalf("read server: %v", err)
	}
	if port != 2222 || hostKey != testHostKey {
		t.Fatalf("port = %d, host key = %q", port, hostKey)
	}
	var envelope []byte
	if err := db.QueryRow(`SELECT envelope FROM secrets WHERE id = ?`, secretID).Scan(&envelope); err != nil {
		t.Fatalf("read secret: %v", err)
	}
	credential, err := secrets.OpenSecret(mk, secrets.SecretID(secretID), secrets.SecretAAD(secretID), envelope)
	if err != nil {
		t.Fatalf("decrypt credential: %v", err)
	}
	if !strings.Contains(string(credential), "OPENSSH PRIVATE KEY") {
		t.Fatalf("credential = %q", credential)
	}

	resp = get(t, client, srv.URL+"/servers")
	list := body(t, resp)
	if !strings.Contains(list, "server-b") || !strings.Contains(list, "server-b.example.invalid") {
		t.Fatalf("list = %q", list)
	}

	resp = post(t, client, srv.URL+"/servers/"+formatInt(id)+"/delete", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete = %d, want 303", resp.StatusCode)
	}
	var servers, secretRows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM servers`).Scan(&servers); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM secrets WHERE id = ?`, secretID).Scan(&secretRows); err != nil {
		t.Fatal(err)
	}
	if servers != 0 || secretRows != 0 {
		t.Fatalf("servers = %d, secret rows = %d, want 0", servers, secretRows)
	}
}

func TestCreateServerRejections(t *testing.T) {
	mk := testMasterKey(t)
	srv, client, db := newTestServer(t, WithMasterKey(mk))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	tests := []struct {
		name   string
		mutate func(url.Values)
	}{
		{"missing name", func(v url.Values) { v.Set("name", "") }},
		{"bad port", func(v url.Values) { v.Set("port", "70000") }},
		{"port not a number", func(v url.Values) { v.Set("port", "abc") }},
		{"bad auth", func(v url.Values) { v.Set("auth_method", "agent") }},
		{"missing credential", func(v url.Values) { v.Set("credential", "") }},
		{"bad sudo mode", func(v url.Values) { v.Set("sudo_mode", "everything") }},
		{"bad access mode", func(v url.Values) { v.Set("access_mode", "sometimes") }},
		{"bad host key", func(v url.Values) { v.Set("host_key_fp", "abc123") }},
		{"host with spaces", func(v url.Values) { v.Set("host", "bad host") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			form := serverFormValues(csrf)
			tt.mutate(form)
			resp := post(t, client, srv.URL+"/servers", form)
			_ = body(t, resp)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
		})
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM servers`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("invalid submissions created %d servers", count)
	}

	resp := post(t, client, srv.URL+"/servers", func() url.Values {
		v := serverFormValues(csrf)
		v.Set("csrf", "wrong")
		return v
	}())
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad CSRF = %d, want 403", resp.StatusCode)
	}
}

func TestCreateServerDuplicateName(t *testing.T) {
	mk := testMasterKey(t)
	srv, client, _ := newTestServer(t, WithMasterKey(mk))
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	resp := post(t, client, srv.URL+"/servers", serverFormValues(csrf))
	_ = body(t, resp)
	resp = post(t, client, srv.URL+"/servers", serverFormValues(csrf))
	_ = body(t, resp)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate name = %d, want 409", resp.StatusCode)
	}
}

func TestServersRequireVaultKey(t *testing.T) {
	srv, client, _ := newTestServer(t)
	loginAsAdmin(t, srv, client)
	resp := get(t, client, srv.URL+"/servers/new")
	_ = body(t, resp)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("form without master key = %d, want 503", resp.StatusCode)
	}
}
