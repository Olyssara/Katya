package web

import (
	"database/sql"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestServicesCRUD(t *testing.T) {
	srv, client, db := newTestServer(t)
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	res, err := db.Exec(`INSERT INTO servers(name, host, ssh_user, auth_method, sudo_mode, created_at)
		VALUES ('srv1', 'example.invalid', 'katya', 'key', 'dedicated', ?)`, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	serverID, _ := res.LastInsertId()

	resp := post(t, client, srv.URL+"/services", url.Values{
		"csrf": {csrf}, "server_id": {formatInt(serverID)}, "unit": {"nginx.service"},
	})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create = %d, want 303", resp.StatusCode)
	}
	var (
		serviceID int64
		monitored bool
	)
	if err := db.QueryRow(`SELECT id, monitored FROM services WHERE unit = 'nginx.service'`).Scan(&serviceID, &monitored); err != nil {
		t.Fatalf("read service: %v", err)
	}
	if monitored {
		t.Fatal("a new service must start unmonitored")
	}

	resp = get(t, client, srv.URL+"/services")
	page := body(t, resp)
	if !strings.Contains(page, "nginx.service") || !strings.Contains(page, "srv1") {
		t.Fatalf("services page = %q", page)
	}

	resp = post(t, client, srv.URL+"/services/"+formatInt(serviceID)+"/toggle", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if err := db.QueryRow(`SELECT monitored FROM services WHERE id = ?`, serviceID).Scan(&monitored); err != nil {
		t.Fatal(err)
	}
	if !monitored {
		t.Fatal("toggle did not enable monitoring")
	}

	resp = post(t, client, srv.URL+"/services/"+formatInt(serviceID)+"/delete", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete = %d, want 303", resp.StatusCode)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM services`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("services = %d, want 0", count)
	}
}

func TestServicesRejections(t *testing.T) {
	srv, client, db := newTestServer(t)
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)
	res, err := db.Exec(`INSERT INTO servers(name, host, ssh_user, auth_method, sudo_mode, created_at)
		VALUES ('srv1', 'example.invalid', 'katya', 'key', 'dedicated', ?)`, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	serverID, _ := res.LastInsertId()

	tests := []struct {
		name   string
		unit   string
		server string
		want   int
	}{
		{"invalid unit", "nginx", formatInt(serverID), http.StatusBadRequest},
		{"shell in unit", "nginx.service; rm -rf /", formatInt(serverID), http.StatusBadRequest},
		{"unknown server", "nginx.service", "999", http.StatusBadRequest},
		{"not a number", "nginx.service", "abc", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := post(t, client, srv.URL+"/services", url.Values{
				"csrf": {csrf}, "server_id": {tt.server}, "unit": {tt.unit},
			})
			_ = body(t, resp)
			if resp.StatusCode != tt.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.want)
			}
		})
	}

	resp := post(t, client, srv.URL+"/services", url.Values{
		"csrf": {csrf}, "server_id": {formatInt(serverID)}, "unit": {"nginx.service"},
	})
	_ = body(t, resp)
	resp = post(t, client, srv.URL+"/services", url.Values{
		"csrf": {csrf}, "server_id": {formatInt(serverID)}, "unit": {"nginx.service"},
	})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate = %d, want 409", resp.StatusCode)
	}

	resp = post(t, client, srv.URL+"/services/1/toggle", url.Values{"csrf": {"wrong"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad CSRF = %d, want 403", resp.StatusCode)
	}
}

func TestServerNodeLinking(t *testing.T) {
	srv, client, db := newTestServer(t)
	loginAsAdmin(t, srv, client)
	csrf := sessionCSRF(t, srv, client)

	res, err := db.Exec(`INSERT INTO servers(name, host, ssh_user, auth_method, sudo_mode, created_at)
		VALUES ('srv1', 'example.invalid', 'katya', 'key', 'dedicated', ?)`, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	serverID, _ := res.LastInsertId()
	res, err = db.Exec(`INSERT INTO identities(role, suite, public_key, fingerprint, status, created_at)
		VALUES ('node', 'KATYA-PQ1', ?, ?, 'active', ?)`,
		[]byte{1}, strings.Repeat("a", 64), time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	identityID, _ := res.LastInsertId()

	resp := post(t, client, srv.URL+"/servers/"+formatInt(serverID)+"/node",
		url.Values{"csrf": {csrf}, "identity_id": {formatInt(identityID)}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("link = %d, want 303", resp.StatusCode)
	}
	var linked sql.NullInt64
	if err := db.QueryRow(`SELECT node_identity_id FROM servers WHERE id = ?`, serverID).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	if !linked.Valid || linked.Int64 != identityID {
		t.Fatalf("linked = %+v, want %d", linked, identityID)
	}
	resp = get(t, client, srv.URL+"/servers")
	page := body(t, resp)
	if !strings.Contains(page, "Unlink") || !strings.Contains(page, strings.Repeat("a", 12)) {
		t.Fatalf("linked server page = %q", page)
	}

	resp = post(t, client, srv.URL+"/servers/"+formatInt(serverID)+"/node",
		url.Values{"csrf": {csrf}, "identity_id": {"0"}})
	_ = body(t, resp)
	if err := db.QueryRow(`SELECT node_identity_id FROM servers WHERE id = ?`, serverID).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	if linked.Valid {
		t.Fatalf("unlink left %+v", linked)
	}

	resp = post(t, client, srv.URL+"/servers/"+formatInt(serverID)+"/node",
		url.Values{"csrf": {csrf}, "identity_id": {"999"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown identity = %d, want 400", resp.StatusCode)
	}
}
