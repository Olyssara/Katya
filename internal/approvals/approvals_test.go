package approvals

import (
	"context"
	"crypto/rand"
	"crypto/sha3"
	"database/sql"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/planner"
	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/secrets"
	"github.com/ClayzaAubert/Katya/internal/store"
)

const testMigrations = "../../migrations"

func setup(t *testing.T) (*sql.DB, string, string) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "katya.db"), testMigrations)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	now := time.Now().Unix()
	res, err := db.Exec(`INSERT INTO servers(name, host, ssh_user, auth_method, sudo_mode, created_at)
		VALUES ('s1', 'example.invalid', 'katya', 'key', 'dedicated', ?)`, now)
	if err != nil {
		t.Fatalf("insert server: %v", err)
	}
	serverID, _ := res.LastInsertId()
	res, err = db.Exec(`INSERT INTO services(server_id, unit) VALUES (?, 'nginx.service')`, serverID)
	if err != nil {
		t.Fatalf("insert service: %v", err)
	}
	serviceID, _ := res.LastInsertId()
	if _, err := db.Exec(`INSERT INTO incidents(id, service_id, fingerprint, severity, state, first_seen, last_seen)
		VALUES ('01JINC', ?, 'fp', 'high', 'PLAN_READY', ?, ?)`, serviceID, now, now); err != nil {
		t.Fatalf("insert incident: %v", err)
	}

	body := `{"root_cause":"bad vhost","steps":[]}`
	sum := sha3.Sum256([]byte(body))
	hash := hex.EncodeToString(sum[:])
	if _, err := db.Exec(`INSERT INTO plans(id, incident_id, version, body_json, hash, signature, status, expires_at, created_at)
		VALUES ('01JPLAN', '01JINC', 1, ?, ?, ?, 'pending', ?, ?)`,
		body, hash, []byte{1}, now+3600, now); err != nil {
		t.Fatalf("insert plan: %v", err)
	}
	return db, "01JPLAN", hash
}

func testIdentity(t *testing.T) *pqcrypto.Identity {
	t.Helper()
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAcceptRecordsSignedDecisions(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name     string
		decision string
		note     string
		want     string
		status   string
	}{
		{"approve", "approve", "", "approve", "approved"},
		{"approve with note", "approve", "reviewed", "approve_note", "approved"},
		{"reject", "reject", "", "reject", "rejected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, planID, _ := setup(t)
			identity := testIdentity(t)
			rec, sig, outcome, err := Accept(ctx, db, identity, nil, Input{
				PlanID: planID, Decision: tt.decision, Note: tt.note,
				Via: "telegram", Actor: "tg:42", Now: time.Now(),
			})
			if err != nil {
				t.Fatalf("accept: %v", err)
			}
			if rec.Decision != tt.want {
				t.Fatalf("decision = %q, want %q", rec.Decision, tt.want)
			}
			wantOutcome := OutcomeApproved
			if tt.status == "rejected" {
				wantOutcome = OutcomeRejected
			}
			if outcome != wantOutcome {
				t.Fatalf("outcome = %q, want %q", outcome, wantOutcome)
			}
			if err := Verify(identity.Public(), rec, sig); err != nil {
				t.Fatalf("signature does not verify: %v", err)
			}
			var status string
			if err := db.QueryRow(`SELECT status FROM plans WHERE id = ?`, planID).Scan(&status); err != nil {
				t.Fatal(err)
			}
			if status != tt.status {
				t.Fatalf("plan status = %q, want %q", status, tt.status)
			}
			var stored interface{}
			if err := db.QueryRow(`SELECT signature FROM approvals WHERE plan_id = ?`, planID).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			if stored == nil {
				t.Fatal("approval signature was not stored")
			}
		})
	}
}

func setT2PlanBody(t *testing.T, db *sql.DB, planID string) {
	t.Helper()
	plan := planner.Plan{
		Timeline:  planner.Timeline{FirstSeen: time.Now().Add(-time.Hour).Unix()},
		RootCause: "package issue",
		Evidence:  []string{"apt failed"},
		Steps: []planner.Step{{
			N: 1, Tier: policy.TierT2,
			Commands: []planner.Command{{Argv: []string{"/usr/bin/apt-get", "install", "-y", "nginx"}}},
			Rollback: "remove the package",
		}},
		Restart:         planner.Restart{Mode: planner.RestartNow},
		Risk:            "package change",
		SuccessCriteria: []string{"nginx active"},
		ExpiresAt:       time.Now().Add(time.Hour).Unix(),
	}
	canonical, err := planner.CanonicalJSON(plan)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha3.Sum256(canonical)
	if _, err := db.Exec(`UPDATE plans SET body_json = ?, hash = ? WHERE id = ?`,
		string(canonical), hex.EncodeToString(sum[:]), planID); err != nil {
		t.Fatal(err)
	}
}

func enableTwoPerson(t *testing.T, db *sql.DB, mk []byte) {
	t.Helper()
	blob, err := secrets.SealSecret(mk, secrets.SettingID(TwoPersonSetting), secrets.SettingAAD(TwoPersonSetting), []byte("true"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO settings(key, value_enc, updated_at) VALUES (?, ?, ?)`,
		TwoPersonSetting, blob, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
}

func TestTwoPersonRule(t *testing.T) {
	ctx := context.Background()
	db, planID, _ := setup(t)
	setT2PlanBody(t, db, planID)
	mk := make([]byte, 32)
	if _, err := rand.Read(mk); err != nil {
		t.Fatal(err)
	}
	defer clear(mk)
	enableTwoPerson(t, db, mk)
	identity := testIdentity(t)
	now := time.Now()

	_, _, outcome, err := Accept(ctx, db, identity, mk, Input{
		PlanID: planID, Decision: "approve", Via: "web", Actor: "admin1", Now: now,
	})
	if err != nil || outcome != OutcomeAwaitingSecond {
		t.Fatalf("first approval = %q, %v; want awaiting_second", outcome, err)
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM plans WHERE id = ?`, planID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "pending" {
		t.Fatalf("status = %q, want pending after one approval", status)
	}

	if _, _, _, err := Accept(ctx, db, identity, mk, Input{
		PlanID: planID, Decision: "approve", Via: "web", Actor: "admin1", Now: now,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("same admin twice: err = %v, want ErrConflict", err)
	}

	_, _, outcome, err = Accept(ctx, db, identity, mk, Input{
		PlanID: planID, Decision: "approve", Via: "telegram", Actor: "tg:2", Now: now,
	})
	if err != nil || outcome != OutcomeApproved {
		t.Fatalf("second admin = %q, %v; want approved", outcome, err)
	}
	if err := db.QueryRow(`SELECT status FROM plans WHERE id = ?`, planID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "approved" {
		t.Fatalf("status = %q, want approved", status)
	}
}

func TestTwoPersonOffByDefault(t *testing.T) {
	ctx := context.Background()
	db, planID, _ := setup(t)
	setT2PlanBody(t, db, planID)
	mk := make([]byte, 32)
	if _, err := rand.Read(mk); err != nil {
		t.Fatal(err)
	}
	defer clear(mk)

	_, _, outcome, err := Accept(ctx, db, testIdentity(t), mk, Input{
		PlanID: planID, Decision: "approve", Via: "web", Actor: "admin1", Now: time.Now(),
	})
	if err != nil || outcome != OutcomeApproved {
		t.Fatalf("outcome = %q, %v; want approved without the setting", outcome, err)
	}
}

func TestTwoPersonRejectStaysImmediate(t *testing.T) {
	ctx := context.Background()
	db, planID, _ := setup(t)
	setT2PlanBody(t, db, planID)
	mk := make([]byte, 32)
	if _, err := rand.Read(mk); err != nil {
		t.Fatal(err)
	}
	defer clear(mk)
	enableTwoPerson(t, db, mk)

	_, _, outcome, err := Accept(ctx, db, testIdentity(t), mk, Input{
		PlanID: planID, Decision: "reject", Via: "web", Actor: "admin1", Now: time.Now(),
	})
	if err != nil || outcome != OutcomeRejected {
		t.Fatalf("reject = %q, %v; want rejected", outcome, err)
	}
}

func TestAcceptRefusals(t *testing.T) {
	ctx := context.Background()
	identity := testIdentity(t)

	tests := []struct {
		name    string
		mutate  func(*sql.DB, *Input)
		wantErr error
	}{
		{"expired", func(db *sql.DB, in *Input) {
			if _, err := db.Exec(`UPDATE plans SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Minute).Unix(), in.PlanID); err != nil {
				t.Error(err)
			}
		}, ErrConflict},
		{"tampered body", func(db *sql.DB, in *Input) {
			if _, err := db.Exec(`UPDATE plans SET body_json = '{"root_cause":"changed"}' WHERE id = ?`, in.PlanID); err != nil {
				t.Error(err)
			}
		}, ErrConflict},
		{"unknown plan", func(_ *sql.DB, in *Input) { in.PlanID = "missing" }, ErrConflict},
		{"invalid decision", func(_ *sql.DB, in *Input) { in.Decision = "maybe" }, nil},
		{"missing actor", func(_ *sql.DB, in *Input) { in.Actor = "" }, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, planID, _ := setup(t)
			in := Input{PlanID: planID, Decision: "approve", Via: "web", Actor: "admin", Now: time.Now()}
			tt.mutate(db, &in)
			_, _, _, err := Accept(ctx, db, identity, nil, in)
			if err == nil {
				t.Fatal("expected an error")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}

	t.Run("nil identity", func(t *testing.T) {
		db, planID, _ := setup(t)
		if _, _, _, err := Accept(ctx, db, nil, nil, Input{PlanID: planID, Decision: "approve", Via: "web", Actor: "admin"}); err == nil {
			t.Fatal("expected nil identity to fail")
		}
	})

	t.Run("second decision", func(t *testing.T) {
		db, planID, _ := setup(t)
		in := Input{PlanID: planID, Decision: "approve", Via: "web", Actor: "admin", Now: time.Now()}
		if _, _, _, err := Accept(ctx, db, identity, nil, in); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := Accept(ctx, db, identity, nil, in); !errors.Is(err, ErrConflict) {
			t.Fatalf("second decision err = %v, want ErrConflict", err)
		}
	})
}
