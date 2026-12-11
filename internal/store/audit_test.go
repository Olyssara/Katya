package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

const migrationDir = "../../migrations"

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "katya.db"), migrationDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestAuditChainAppendAndVerify(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)

	h1, err := AppendAudit(ctx, db, AuditEntry{
		TS: 100, Actor: "admin", Action: "auth.login", Target: "admin", Detail: `{"ip":"127.0.0.1"}`,
	})
	if err != nil {
		t.Fatalf("append 1: %v", err)
	}
	h2, err := AppendAudit(ctx, db, AuditEntry{
		TS: 200, Actor: "tg:42", Action: "plan.approve", Target: "P1", Detail: `{"hash":"abc"}`,
	})
	if err != nil {
		t.Fatalf("append 2: %v", err)
	}
	if h1 == h2 || len(h1) != 64 {
		t.Fatalf("hashes = %q, %q", h1, h2)
	}

	verified, err := VerifyAudit(ctx, db)
	if err != nil || verified != 2 {
		t.Fatalf("VerifyAudit = %d, %v; want 2, nil", verified, err)
	}

	if _, err := db.Exec(`UPDATE audit_log SET actor = 'evil'`); err == nil {
		t.Fatal("UPDATE must be refused by the append-only triggers")
	}
	if _, err := db.Exec(`DELETE FROM audit_log`); err == nil {
		t.Fatal("DELETE must be refused by the append-only triggers")
	}
}

func TestAuditDetectsTampering(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	for i := 0; i < 3; i++ {
		if _, err := AppendAudit(ctx, db, AuditEntry{
			TS: int64(100 + i), Actor: "admin", Action: "test", Target: "t", Detail: `{}`,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`DROP TRIGGER audit_log_no_update`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE audit_log SET actor = 'evil' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAudit(ctx, db); err == nil {
		t.Fatal("modified entry was not detected")
	}

	// A deleted middle entry also breaks the chain.
	db2 := openTestDB(t)
	for i := 0; i < 3; i++ {
		if _, err := AppendAudit(ctx, db2, AuditEntry{
			TS: int64(100 + i), Actor: "admin", Action: "test", Detail: `{}`,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db2.Exec(`DROP TRIGGER audit_log_no_delete`); err != nil {
		t.Fatal(err)
	}
	if _, err := db2.Exec(`DELETE FROM audit_log WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAudit(ctx, db2); err == nil {
		t.Fatal("deleted entry was not detected")
	}
}

func TestAppendAuditValidation(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	if _, err := AppendAudit(ctx, db, AuditEntry{Action: "x"}); err == nil {
		t.Fatal("expected a missing actor to fail")
	}
	if _, err := AppendAudit(ctx, db, AuditEntry{Actor: "admin"}); err == nil {
		t.Fatal("expected a missing action to fail")
	}
}

