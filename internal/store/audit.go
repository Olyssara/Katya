package store

import (
	"context"
	"crypto/sha3"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// AuditEntry is one append-only audit record. Detail must be JSON and must
// never contain secrets.
type AuditEntry struct {
	TS     int64
	Actor  string
	Action string
	Target string
	Detail string
}

// DBTX is satisfied by *sql.DB and *sql.Tx.
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// GenesisAuditHash is the prev_hash of the first entry.
var GenesisAuditHash = strings.Repeat("0", 64)

// AppendAudit chains an entry to the previous hash and inserts it. Callers
// should pass the same transaction as the audited change.
func AppendAudit(ctx context.Context, q DBTX, entry AuditEntry) (string, error) {
	if entry.Actor == "" || entry.Action == "" {
		return "", fmt.Errorf("store: audit actor and action are required")
	}
	if entry.TS == 0 {
		entry.TS = time.Now().Unix()
	}
	prev := GenesisAuditHash
	err := q.QueryRowContext(ctx, `SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("store: read previous audit hash: %w", err)
	}
	hash := auditHash(prev, entry)
	if _, err := q.ExecContext(ctx,
		`INSERT INTO audit_log(ts, actor, action, target, detail_json, prev_hash, hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		entry.TS, entry.Actor, entry.Action, nullString(entry.Target), nullString(entry.Detail), prev, hash,
	); err != nil {
		return "", fmt.Errorf("store: append audit: %w", err)
	}
	return hash, nil
}

// auditHash is SHA3-256 over NUL-separated fields so boundaries are
// unambiguous. It matches docs/database.md § Audit chain.
func auditHash(prev string, e AuditEntry) string {
	fields := []string{prev, strconv.FormatInt(e.TS, 10), e.Actor, e.Action, e.Target, e.Detail}
	sum := sha3.Sum256([]byte(strings.Join(fields, "\x00")))
	return hex.EncodeToString(sum[:])
}

// VerifyAudit recomputes the chain and returns the number of verified
// entries. A truncated tail is not detectable without an external checkpoint.
func VerifyAudit(ctx context.Context, db *sql.DB) (int, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT ts, actor, action, COALESCE(target, ''), COALESCE(detail_json, ''), prev_hash, hash
		 FROM audit_log ORDER BY id`)
	if err != nil {
		return 0, fmt.Errorf("store: read audit log: %w", err)
	}
	defer func() { _ = rows.Close() }()

	prev := GenesisAuditHash
	verified := 0
	for rows.Next() {
		var (
			entry          AuditEntry
			gotPrev, gotHash string
		)
		if err := rows.Scan(&entry.TS, &entry.Actor, &entry.Action, &entry.Target, &entry.Detail, &gotPrev, &gotHash); err != nil {
			return verified, fmt.Errorf("store: scan audit row: %w", err)
		}
		if gotPrev != prev {
			return verified, fmt.Errorf("store: audit chain broken at entry %d (prev hash mismatch)", verified+1)
		}
		if want := auditHash(prev, entry); want != gotHash {
			return verified, fmt.Errorf("store: audit chain broken at entry %d (hash mismatch)", verified+1)
		}
		prev = gotHash
		verified++
	}
	return verified, rows.Err()
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
