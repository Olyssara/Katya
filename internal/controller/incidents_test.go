package controller

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/proto"
	"github.com/ClayzaAubert/Katya/internal/store"
)

const testNodeFingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func setupIncidentDB(t *testing.T) *sql.DB {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "katya.db"), testMigrations)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	res, err := db.Exec(`INSERT INTO identities(role, suite, public_key, fingerprint, status, created_at)
		VALUES ('node', 'KATYA-PQ1', ?, ?, 'active', ?)`, []byte{1}, testNodeFingerprint, time.Now().Unix())
	if err != nil {
		t.Fatalf("insert identity: %v", err)
	}
	identityID, _ := res.LastInsertId()
	res, err = db.Exec(`INSERT INTO servers(name, host, ssh_user, auth_method, sudo_mode, node_identity_id, created_at)
		VALUES ('s1', 'example.invalid', 'katya', 'key', 'dedicated', ?, ?)`, identityID, time.Now().Unix())
	if err != nil {
		t.Fatalf("insert server: %v", err)
	}
	serverID, _ := res.LastInsertId()
	if _, err := db.Exec(`INSERT INTO services(server_id, unit, monitored) VALUES (?, 'nginx.service', 1)`, serverID); err != nil {
		t.Fatalf("insert service: %v", err)
	}
	return db
}

func incidentMsg(t *testing.T, ts int64, unit, fingerprint string) proto.Message {
	t.Helper()
	msg, err := proto.New("01JMSG", "incident", 1, 0, proto.Incident{
		Fingerprint: fingerprint,
		Unit:        unit,
		Kind:        "failed",
		FirstSeen:   ts,
		Count:       1,
		Severity:    "high",
		Summary:     "crashed",
		LogExcerpt:  "config error: password=hunter2",
	})
	if err != nil {
		t.Fatal(err)
	}
	msg.TS = ts
	return msg
}

func TestRecordIncidentDedupAndCooldown(t *testing.T) {
	ctx := context.Background()
	db := setupIncidentDB(t)
	now := time.Now().Unix()
	fp := strings.Repeat("a", 64)
	cooldown := 10 * time.Minute

	first, err := recordIncident(ctx, db, testNodeFingerprint, incidentMsg(t, now, "nginx.service", fp), cooldown)
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	if first == "" {
		t.Fatal("incident was not recorded")
	}

	second, err := recordIncident(ctx, db, testNodeFingerprint, incidentMsg(t, now+60, "nginx.service", fp), cooldown)
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if second != first {
		t.Fatalf("within cooldown: got %q, want merge into %q", second, first)
	}
	var count int
	if err := db.QueryRow(`SELECT count FROM incidents WHERE id = ?`, first).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("count = %d, want 2", count)
	}

	third, err := recordIncident(ctx, db, testNodeFingerprint,
		incidentMsg(t, now+int64(cooldown/time.Second)+120, "nginx.service", fp), cooldown)
	if err != nil {
		t.Fatalf("third: %v", err)
	}
	if third == first {
		t.Fatal("after the cooldown a new incident must be created")
	}

	var events int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE source = 'node'`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 2 {
		t.Fatalf("events = %d, want 2 (one per new incident)", events)
	}
	var payload string
	if err := db.QueryRow(`SELECT payload_json FROM events LIMIT 1`).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(payload, "hunter2") {
		t.Fatalf("stored payload leaked a secret: %q", payload)
	}
	if !strings.Contains(payload, "[REDACTED:secret]") {
		t.Fatalf("stored payload is not redacted: %q", payload)
	}
}

func TestEnsureNodeIdentity(t *testing.T) {
	db := setupIncidentDB(t)
	identity, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := ensureNodeIdentity(ctx, db, identity.Public()); err != nil {
			t.Fatalf("ensure: %v", err)
		}
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM identities WHERE fingerprint = ?`,
		pqcrypto.IdentityFingerprint(identity.Public())).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("identities = %d, want 1 (idempotent)", count)
	}
}

func TestNodeServerID(t *testing.T) {
	db := setupIncidentDB(t)
	id, ok := nodeServerID(context.Background(), db, testNodeFingerprint)
	if !ok || id == 0 {
		t.Fatalf("lookup = %d, %v", id, ok)
	}
	if _, ok := nodeServerID(context.Background(), db, strings.Repeat("f", 64)); ok {
		t.Fatal("an unknown fingerprint must not resolve")
	}
	if topic := serverTopic(id, true); topic != fmt.Sprintf("server:%d", id) {
		t.Fatalf("topic = %q", topic)
	}
	if topic := serverTopic(0, false); topic != "plans" {
		t.Fatalf("fallback topic = %q", topic)
	}
}

func TestRecordIncidentIgnoresUnknownSources(t *testing.T) {
	ctx := context.Background()
	db := setupIncidentDB(t)
	now := time.Now().Unix()
	fp := strings.Repeat("b", 64)

	id, err := recordIncident(ctx, db, strings.Repeat("f", 64), incidentMsg(t, now, "nginx.service", fp), 0)
	if err != nil || id != "" {
		t.Fatalf("unknown node: id = %q, err = %v, want ignored", id, err)
	}
	id, err = recordIncident(ctx, db, testNodeFingerprint, incidentMsg(t, now, "sshd.service", fp), 0)
	if err != nil || id != "" {
		t.Fatalf("unmonitored unit: id = %q, err = %v, want ignored", id, err)
	}
	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM incidents`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("incidents = %d, want 0", rows)
	}
}

func TestRecordIncidentRejectsMalformed(t *testing.T) {
	ctx := context.Background()
	db := setupIncidentDB(t)
	now := time.Now().Unix()

	if _, err := recordIncident(ctx, db, testNodeFingerprint,
		incidentMsg(t, now, "nginx.service", "not-a-fingerprint"), 0); err == nil {
		t.Fatal("expected an invalid fingerprint to be rejected")
	}
	msg := incidentMsg(t, now, "nginx.service", strings.Repeat("c", 64))
	msg.Body = []byte(`{"fingerprint":"` + strings.Repeat("c", 64) + `"}`)
	if _, err := recordIncident(ctx, db, testNodeFingerprint, msg, 0); err == nil {
		t.Fatal("expected a missing unit to be rejected")
	}
}
