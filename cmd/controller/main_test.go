package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/store"
)

func TestRunRejectsBadArguments(t *testing.T) {
	tests := [][]string{
		{},
		{"bogus"},
		{"vault"},
		{"vault", "bad"},
	}
	for _, args := range tests {
		if err := run(args); err == nil {
			t.Fatalf("run(%q) unexpectedly succeeded", args)
		}
	}
}

func TestGenkeyCLI(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	publicOut := filepath.Join(dir, "controller.pub")
	if err := run([]string{"genkey", "--data", dataDir, "--public-out", publicOut}); err != nil {
		t.Fatalf("genkey: %v", err)
	}
	pub, err := os.ReadFile(publicOut)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pqcrypto.ParsePublicIdentity(pub); err != nil {
		t.Fatalf("public identity is invalid: %v", err)
	}
	// A second invocation must reuse the identity, not replace it.
	if err := run([]string{"genkey", "--data", dataDir, "--public-out", publicOut}); err != nil {
		t.Fatalf("second genkey: %v", err)
	}
	pub2, err := os.ReadFile(publicOut)
	if err != nil {
		t.Fatal(err)
	}
	if string(pub) != string(pub2) {
		t.Fatal("genkey regenerated the identity instead of reusing it")
	}
}

func TestAuditVerifyCLI(t *testing.T) {
	dir := t.TempDir()
	migrations := filepath.Join("..", "..", "migrations")
	db, err := store.Open(context.Background(), filepath.Join(dir, "katya.db"), migrations)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := store.AppendAudit(context.Background(), db, store.AuditEntry{
		Actor: "admin", Action: "test", Detail: `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"audit", "verify", "--data", dir, "--migrations", migrations}); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	if err := run([]string{"audit", "verify", "--migrations", migrations}); err == nil {
		t.Fatal("expected a missing --data to fail")
	}
	if err := run([]string{"audit"}); err == nil {
		t.Fatal("expected a missing subcommand to fail")
	}
}

func TestVaultInitCLI(t *testing.T) {
	dir := t.TempDir()
	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("cli-passphrase\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(dir, "data")
	recovery := filepath.Join(dir, "recovery.key")
	err := run([]string{
		"vault", "init",
		"--data", dataDir,
		"--pass-file", passFile,
		"--recovery-out", recovery,
	})
	if err != nil {
		t.Fatalf("vault init: %v", err)
	}
	for _, path := range []string{filepath.Join(dataDir, "vault.json"), recovery} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("expected %s: %v", path, err)
		}
	}
}
