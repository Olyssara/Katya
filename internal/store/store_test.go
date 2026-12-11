package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenAppliesMigrationsIdempotently(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "katya.db")
	migrations := filepath.Join("..", "..", "migrations")

	db, err := Open(ctx, dbPath, migrations)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	var tables int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name IN ('admins','vault_meta','audit_log','schema_migrations')`).Scan(&tables); err != nil {
		t.Fatalf("count tables: %v", err)
	}
	if tables != 4 {
		t.Fatalf("got %d expected tables, want 4", tables)
	}
	entries, err := os.ReadDir(migrations)
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	wantMigrations := 0
	for _, entry := range entries {
		if !entry.IsDir() && filepath.Ext(entry.Name()) == ".sql" {
			wantMigrations++
		}
	}
	var versions int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&versions); err != nil {
		t.Fatalf("count versions: %v", err)
	}
	if versions != wantMigrations {
		t.Fatalf("got %d applied migrations, want %d", versions, wantMigrations)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	db2, err := Open(ctx, dbPath, migrations)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer func() {
		if err := db2.Close(); err != nil {
			t.Errorf("close reopened db: %v", err)
		}
	}()
	if err := db2.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&versions); err != nil {
		t.Fatalf("count versions after reopen: %v", err)
	}
	if versions != wantMigrations {
		t.Fatalf("migration reapplied: got %d versions, want %d", versions, wantMigrations)
	}
}

func TestParameterizedQueriesAndForeignKeys(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "katya.db"), filepath.Join("..", "..", "migrations"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close db: %v", err)
		}
	}()

	now := time.Now().Unix()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO admins(username, password_hash, role, created_at) VALUES (?, ?, ?, ?)`,
		"admin", "argon2id$test-hash", "owner", now,
	); err != nil {
		t.Fatalf("insert admin: %v", err)
	}
	var username, role string
	if err := db.QueryRowContext(ctx,
		`SELECT username, role FROM admins WHERE username = ?`, "admin",
	).Scan(&username, &role); err != nil {
		t.Fatalf("select admin: %v", err)
	}
	if username != "admin" || role != "owner" {
		t.Fatalf("got (%q, %q), want (admin, owner)", username, role)
	}

	if _, err := db.ExecContext(ctx,
		`INSERT INTO services(server_id, unit) VALUES (?, ?)`, 999, "nginx.service",
	); err == nil {
		t.Fatal("foreign_keys=ON: insert with missing server_id must be refused")
	}
}

func TestVersionOf(t *testing.T) {
	tests := []struct {
		name    string
		want    int
		wantErr bool
	}{
		{"0001_init.sql", 1, false},
		{"0042_add_events.sql", 42, false},
		{"init.sql", 0, true},
		{"0000_bad.sql", 0, true},
		{"abc_init.sql", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := versionOf(tt.name)
			if (err != nil) != tt.wantErr {
				t.Fatalf("versionOf(%q) error = %v, wantErr %v", tt.name, err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("versionOf(%q) = %d, want %d", tt.name, got, tt.want)
			}
		})
	}
}
