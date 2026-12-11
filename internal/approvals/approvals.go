// Package approvals records hash-bound plan decisions from any channel
// (dashboard, Telegram). The signed record binds the decision to the exact
// plan hash that was displayed.
package approvals

import (
	"context"
	"crypto/sha3"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ClayzaAubert/Katya/internal/planner"
	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/secrets"
	"github.com/ClayzaAubert/Katya/internal/store"
)

// Context is the signature domain separator for approval records.
const Context = "katya/approval/v1"

// TwoPersonSetting enables the two-person rule for T2 plans.
const TwoPersonSetting = "approval.two_person"

// ErrConflict marks refusals the caller should surface as 409/expired rather
// than an internal error.
var ErrConflict = errors.New("approvals: conflict")

// Outcome is what a decision did.
type Outcome string

const (
	// OutcomeApproved means the plan is approved.
	OutcomeApproved Outcome = "approved"
	// OutcomeRejected means the plan is rejected.
	OutcomeRejected Outcome = "rejected"
	// OutcomeAwaitingSecond means one approval was recorded but the
	// two-person rule needs a second, distinct admin.
	OutcomeAwaitingSecond Outcome = "awaiting_second"
)

// Record is the canonical, signed approval record.
type Record struct {
	PlanID   string `json:"plan_id"`
	PlanHash string `json:"plan_hash"`
	Decision string `json:"decision"`
	Note     string `json:"note,omitempty"`
	Via      string `json:"via"`
	Actor    string `json:"actor"`
	TS       int64  `json:"ts"`
}

// Input describes a decision to record.
type Input struct {
	PlanID   string
	Decision string // approve | reject
	Note     string
	Via      string // web | telegram
	Actor    string
	Now      time.Time
}

// Accept validates the plan, records the decision transactionally and returns
// the signed record and its outcome. It refuses non-pending plans, expired
// approvals and any body that no longer hashes to the stored plan hash. When
// the two-person rule applies (mk unlocks it), a T2 plan stays pending until
// two distinct admins approve.
func Accept(ctx context.Context, db *sql.DB, identity *pqcrypto.Identity, mk []byte, in Input) (Record, []byte, Outcome, error) {
	if db == nil {
		return Record{}, nil, "", fmt.Errorf("approvals: nil database")
	}
	if identity == nil {
		return Record{}, nil, "", fmt.Errorf("approvals: controller identity is required")
	}
	if in.PlanID == "" {
		return Record{}, nil, "", fmt.Errorf("approvals: plan id is required")
	}
	switch in.Decision {
	case "approve", "reject":
	default:
		return Record{}, nil, "", fmt.Errorf("approvals: invalid decision %q", in.Decision)
	}
	if in.Actor == "" || in.Via == "" {
		return Record{}, nil, "", fmt.Errorf("approvals: actor and via are required")
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}

	var (
		body, hash, status string
		expiresAt          int64
	)
	err := db.QueryRowContext(ctx,
		`SELECT body_json, hash, status, expires_at FROM plans WHERE id = ?`, in.PlanID,
	).Scan(&body, &hash, &status, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Record{}, nil, "", fmt.Errorf("%w: plan %s not found", ErrConflict, in.PlanID)
	}
	if err != nil {
		return Record{}, nil, "", fmt.Errorf("approvals: load plan: %w", err)
	}
	if status != "pending" {
		return Record{}, nil, "", fmt.Errorf("%w: plan is %s, not pending", ErrConflict, status)
	}
	if !time.Unix(expiresAt, 0).After(now) {
		return Record{}, nil, "", fmt.Errorf("%w: plan approval has expired", ErrConflict)
	}
	sum := sha3.Sum256([]byte(body))
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(hash)) != 1 {
		return Record{}, nil, "", fmt.Errorf("%w: stored plan body does not match its hash", ErrConflict)
	}

	decision := in.Decision
	if decision == "approve" && in.Note != "" {
		decision = "approve_note"
	}
	rec := Record{
		PlanID:   in.PlanID,
		PlanHash: hash,
		Decision: decision,
		Note:     in.Note,
		Via:      in.Via,
		Actor:    in.Actor,
		TS:       now.Unix(),
	}
	canonical, err := planner.CanonicalJSON(rec)
	if err != nil {
		return Record{}, nil, "", fmt.Errorf("approvals: canonicalize: %w", err)
	}
	sig, err := identity.SignDetached(Context, canonical)
	if err != nil {
		return Record{}, nil, "", fmt.Errorf("approvals: sign: %w", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return Record{}, nil, "", fmt.Errorf("approvals: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	twoPerson, err := twoPersonRequired(ctx, tx, mk, body)
	if err != nil {
		return Record{}, nil, "", err
	}
	outcome := OutcomeApproved
	if decision == "reject" {
		outcome = OutcomeRejected
	}

	if decision != "reject" && twoPerson {
		var selfApprovals, otherApprovals int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM approvals
			 WHERE plan_id = ? AND plan_hash = ? AND actor = ? AND decision IN ('approve', 'approve_note')`,
			rec.PlanID, rec.PlanHash, rec.Actor,
		).Scan(&selfApprovals); err != nil {
			return Record{}, nil, "", fmt.Errorf("approvals: count own approvals: %w", err)
		}
		if selfApprovals > 0 {
			return Record{}, nil, "", fmt.Errorf("%w: this admin already approved; a second admin must approve", ErrConflict)
		}
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM approvals
			 WHERE plan_id = ? AND plan_hash = ? AND actor <> ? AND decision IN ('approve', 'approve_note')`,
			rec.PlanID, rec.PlanHash, rec.Actor,
		).Scan(&otherApprovals); err != nil {
			return Record{}, nil, "", fmt.Errorf("approvals: count other approvals: %w", err)
		}
		if err := insertApproval(ctx, tx, rec, sig); err != nil {
			return Record{}, nil, "", err
		}
		if otherApprovals > 0 {
			// The second distinct admin completes the approval.
			res, err := tx.ExecContext(ctx,
				`UPDATE plans SET status = 'approved' WHERE id = ? AND status = 'pending'`, rec.PlanID)
			if err != nil {
				return Record{}, nil, "", fmt.Errorf("approvals: update plan: %w", err)
			}
			changed, err := res.RowsAffected()
			if err != nil || changed != 1 {
				return Record{}, nil, "", fmt.Errorf("%w: plan is no longer pending", ErrConflict)
			}
		} else {
			outcome = OutcomeAwaitingSecond
		}
	} else {
		newStatus := "approved"
		if decision == "reject" {
			newStatus = "rejected"
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE plans SET status = ? WHERE id = ? AND status = 'pending'`, newStatus, rec.PlanID)
		if err != nil {
			return Record{}, nil, "", fmt.Errorf("approvals: update plan: %w", err)
		}
		changed, err := res.RowsAffected()
		if err != nil || changed != 1 {
			return Record{}, nil, "", fmt.Errorf("%w: plan is no longer pending", ErrConflict)
		}
		if err := insertApproval(ctx, tx, rec, sig); err != nil {
			return Record{}, nil, "", err
		}
	}

	auditDetail, err := json.Marshal(map[string]string{
		"hash": rec.PlanHash, "via": rec.Via, "decision": rec.Decision, "outcome": string(outcome),
	})
	if err != nil {
		return Record{}, nil, "", fmt.Errorf("approvals: encode audit: %w", err)
	}
	if _, err := store.AppendAudit(ctx, tx, store.AuditEntry{
		TS: rec.TS, Actor: rec.Actor, Action: "plan." + rec.Decision,
		Target: rec.PlanID, Detail: string(auditDetail),
	}); err != nil {
		return Record{}, nil, "", err
	}
	if err := tx.Commit(); err != nil {
		return Record{}, nil, "", fmt.Errorf("approvals: commit: %w", err)
	}
	return rec, sig, outcome, nil
}

func insertApproval(ctx context.Context, tx *sql.Tx, rec Record, sig []byte) error {
	var note any
	if rec.Note != "" {
		note = rec.Note
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO approvals(plan_id, plan_hash, decision, note, via, actor, signature, ts)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.PlanID, rec.PlanHash, rec.Decision, note, rec.Via, rec.Actor, sig, rec.TS,
	); err != nil {
		return fmt.Errorf("approvals: insert: %w", err)
	}
	return nil
}

// twoPersonRequired reports whether the setting is "true" and the plan has a
// T2 step. A missing key or unreadable setting means the rule is off.
func twoPersonRequired(ctx context.Context, tx *sql.Tx, mk []byte, body string) (bool, error) {
	if len(mk) == 0 {
		return false, nil
	}
	var blob []byte
	err := tx.QueryRowContext(ctx,
		`SELECT value_enc FROM settings WHERE key = ?`, TwoPersonSetting).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("approvals: read two-person setting: %w", err)
	}
	value, err := secrets.OpenSecret(mk, secrets.SettingID(TwoPersonSetting), secrets.SettingAAD(TwoPersonSetting), blob)
	if err != nil {
		return false, fmt.Errorf("approvals: decrypt two-person setting: %w", err)
	}
	if string(value) != "true" {
		return false, nil
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	var plan planner.Plan
	if err := dec.Decode(&plan); err != nil {
		return false, nil // the executor refuses undecodable plans anyway
	}
	for _, step := range plan.Steps {
		if step.Tier == policy.TierT2 {
			return true, nil
		}
	}
	return false, nil
}

// Verify checks a stored record against the pinned controller identity.
func Verify(pub pqcrypto.PublicIdentity, rec Record, sig []byte) error {
	canonical, err := planner.CanonicalJSON(rec)
	if err != nil {
		return err
	}
	return pqcrypto.VerifyDetached(pub, Context, canonical, sig)
}
