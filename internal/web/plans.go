package web

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ClayzaAubert/Katya/internal/approvals"
	"github.com/ClayzaAubert/Katya/internal/planner"
	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/secrets"
)

// PlanExecutor runs an approved plan and returns its final state and reason.
// stepApprovals carries explicit T2 per-step approvals.
type PlanExecutor interface {
	Execute(ctx context.Context, planID string, stepApprovals map[int]bool) (state, reason string, err error)
}

type planRow struct {
	ID         string
	IncidentID string
	Version    int
	Hash       string
	Status     string
	ExpiresAt  int64
	CreatedAt  int64
}

func (p planRow) Hash8() string {
	if len(p.Hash) < 8 {
		return p.Hash
	}
	return p.Hash[:8]
}

type planDetail struct {
	planRow
	Body       string
	CSRF       string
	Expires    string
	CanDecide   bool
	CanExecute  bool
	HasT2       bool
	RequireTOTP bool
	Notice      string
	Err         string
}

func (s *Server) listPendingPlans(ctx context.Context) ([]planRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, incident_id, version, hash, status, expires_at, created_at
		 FROM plans WHERE status = 'pending' ORDER BY expires_at`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var plans []planRow
	for rows.Next() {
		var p planRow
		if err := rows.Scan(&p.ID, &p.IncidentID, &p.Version, &p.Hash, &p.Status, &p.ExpiresAt, &p.CreatedAt); err != nil {
			return nil, err
		}
		plans = append(plans, p)
	}
	return plans, rows.Err()
}

func (s *Server) handlePlans(w http.ResponseWriter, r *http.Request, _ *session) {
	plans, err := s.listPendingPlans(r.Context())
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	render(r.Context(), w, http.StatusOK, plansPage(plans))
}

// handlePlansFragment serves the htmx-swappable table without the layout.
func (s *Server) handlePlansFragment(w http.ResponseWriter, r *http.Request, _ *session) {
	plans, err := s.listPendingPlans(r.Context())
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	render(r.Context(), w, http.StatusOK, plansTable(plans))
}

func (s *Server) loadPlan(ctx context.Context, id string) (planRow, string, error) {
	var p planRow
	var body string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, incident_id, version, hash, status, expires_at, created_at, body_json
		 FROM plans WHERE id = ?`, id,
	).Scan(&p.ID, &p.IncidentID, &p.Version, &p.Hash, &p.Status, &p.ExpiresAt, &p.CreatedAt, &body)
	if err != nil {
		return planRow{}, "", err
	}
	return p, body, nil
}

func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request, sess *session) {
	p, body, err := s.loadPlan(r.Context(), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	t2 := planT2Steps(body)
	requireTOTP := false
	if len(t2) > 0 {
		enabled, err := s.totpEnabled(r, sess.AdminID)
		if err != nil {
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}
		requireTOTP = enabled
	}
	detail := planDetail{
		planRow:     p,
		Body:        prettyJSON(body),
		CSRF:        sess.CSRF,
		Expires:     time.Unix(p.ExpiresAt, 0).UTC().Format(time.RFC3339),
		CanDecide:   p.Status == "pending" && time.Unix(p.ExpiresAt, 0).After(s.now()),
		CanExecute:  p.Status == "approved" && time.Unix(p.ExpiresAt, 0).After(s.now()),
		HasT2:       len(t2) > 0,
		RequireTOTP: requireTOTP,
		Notice:      planNotice(r.URL.Query().Get("notice")),
	}
	render(r.Context(), w, http.StatusOK, planPage(detail))
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request, sess *session) {
	s.decide(w, r, sess, "approve")
}

func (s *Server) handleReject(w http.ResponseWriter, r *http.Request, sess *session) {
	s.decide(w, r, sess, "reject")
}

// decide records a signed approval or rejection through the shared approvals
// service. It refuses when the plan is not pending, expired, or when the
// stored body no longer hashes to the approved hash (tampering).
func (s *Server) decide(w http.ResponseWriter, r *http.Request, sess *session, decision string) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if s.identity == nil {
		http.Error(w, "controller identity is not configured (run genkey)", http.StatusServiceUnavailable)
		return
	}

	planID := r.PathValue("id")
	_, _, outcome, err := approvals.Accept(r.Context(), s.db, s.identity, s.mk, approvals.Input{
		PlanID:   planID,
		Decision: decision,
		Note:     r.FormValue("note"),
		Via:      "web",
		Actor:    sess.Username,
		Now:      s.now(),
	})
	switch {
	case errors.Is(err, approvals.ErrConflict):
		http.Error(w, err.Error(), http.StatusConflict)
		return
	case err != nil:
		slog.Error("approval failed", "plan", planID, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.hub.Publish("plans", "plan decided: "+planID)
	s.hub.Publish("plan:"+planID, "plan decided: "+decision)
	if outcome == approvals.OutcomeAwaitingSecond {
		http.Redirect(w, r, "/plans/"+planID+"?notice=awaiting-second", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/plans/"+planID, http.StatusSeeOther)
}

func (s *Server) handleExecute(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if s.planExecutor == nil {
		http.Error(w, "execution is not configured", http.StatusServiceUnavailable)
		return
	}
	planID := r.PathValue("id")
	p, body, err := s.loadPlan(r.Context(), planID)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if p.Status != "approved" {
		http.Error(w, "plan is not approved", http.StatusConflict)
		return
	}
	if !time.Unix(p.ExpiresAt, 0).After(s.now()) {
		http.Error(w, "plan approval has expired", http.StatusConflict)
		return
	}
	stepApprovals, status, err := s.t2Approvals(r, sess, body)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	state, reason, err := s.planExecutor.Execute(r.Context(), planID, stepApprovals)
	if err != nil {
		slog.Error("plan execution failed", "plan", planID, "error", err)
		http.Error(w, "Execution failed. Check the controller log for details.", http.StatusInternalServerError)
		return
	}
	s.hub.Publish("plan:"+planID, "executed: "+state)
	render(r.Context(), w, http.StatusOK, executionResultPage(planID, state, reason))
}

// planT2Steps returns the T2 step numbers in a stored plan body.
func planT2Steps(body string) []int {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	var plan planner.Plan
	if err := dec.Decode(&plan); err != nil {
		return nil
	}
	var steps []int
	for _, step := range plan.Steps {
		if step.Tier == policy.TierT2 {
			steps = append(steps, step.N)
		}
	}
	return steps
}

// t2Approvals verifies the extra confirmation T2 steps need and returns the
// per-step approvals. Plans without T2 steps need none.
func (s *Server) t2Approvals(r *http.Request, sess *session, body string) (map[int]bool, int, error) {
	steps := planT2Steps(body)
	if len(steps) == 0 {
		return nil, 0, nil
	}
	enabled, err := s.totpEnabled(r, sess.AdminID)
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("database error")
	}
	if enabled {
		if len(s.mk) == 0 {
			return nil, http.StatusServiceUnavailable, fmt.Errorf("vault key is not available")
		}
		var enc []byte
		if err := s.db.QueryRowContext(r.Context(),
			`SELECT totp_secret_enc FROM admins WHERE id = ?`, sess.AdminID).Scan(&enc); err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("database error")
		}
		secret, err := secrets.OpenSecret(s.mk, totpID(sess.AdminID), totpAAD(sess.AdminID), enc)
		if err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("internal error")
		}
		defer clear(secret)
		if !verifyTOTP(secret, r.FormValue("code"), s.now()) {
			return nil, http.StatusBadRequest, fmt.Errorf("a valid authenticator code is required for T2 steps")
		}
	} else if r.FormValue("confirm_t2") != "yes" {
		return nil, http.StatusBadRequest, fmt.Errorf("T2 steps need explicit confirmation")
	}
	out := make(map[int]bool, len(steps))
	for _, n := range steps {
		out[n] = true
	}
	return out, 0, nil
}

// planNotice maps a query code to human-readable text.
func planNotice(code string) string {
	switch code {
	case "awaiting-second":
		return "One approval recorded. A second admin must approve this T2 plan."
	default:
		return ""
	}
}

func formatUnix(ts int64) string {
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}

func prettyJSON(body string) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(body), "", "  "); err != nil {
		return body
	}
	return buf.String()
}

