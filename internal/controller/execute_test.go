package controller

import (
	"context"
	"crypto/sha3"
	"database/sql"
	"encoding/hex"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/executor"
	"github.com/ClayzaAubert/Katya/internal/incidents"
	"github.com/ClayzaAubert/Katya/internal/planner"
	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/sshx"
)

type scriptedRunner struct {
	mu        sync.Mutex
	calls     []policy.Action
	failFor   map[string]int
	stdoutFor map[string][]byte
}

func newScriptedRunner() *scriptedRunner {
	return &scriptedRunner{failFor: map[string]int{}, stdoutFor: map[string][]byte{}}
}

func (r *scriptedRunner) RunAction(_ context.Context, a policy.Action, _ sshx.Limits) (sshx.Output, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, a)
	key := policy.CanonicalAction(a)
	if code, ok := r.failFor[key]; ok {
		return sshx.Output{ExitCode: code}, nil
	}
	return sshx.Output{ExitCode: 0, Stdout: r.stdoutFor[key]}, nil
}

func (r *scriptedRunner) snapshot() []policy.Action {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]policy.Action(nil), r.calls...)
}

func executablePlan(now time.Time, newContent string) planner.Plan {
	return planner.Plan{
		Timeline:  planner.Timeline{FirstSeen: now.Add(-time.Hour).Unix()},
		RootCause: "bad vhost",
		Evidence:  []string{"journal: invalid directive"},
		Steps: []planner.Step{
			{N: 1, Tier: policy.TierT1, Commands: []planner.Command{
				{Tool: "restart_unit", Unit: "nginx.service"},
			}},
			{N: 2, Tier: policy.TierT1, Commands: []planner.Command{
				{Tool: "write_file_with_backup", Path: "/etc/nginx/conf.d/app.conf",
					Size: int64(len(newContent)), Content: newContent},
			}, Verify: []planner.Command{
				{Argv: []string{"/usr/sbin/nginx", "-t"}},
			}, Rollback: "restore the previous vhost"},
		},
		Restart:         planner.Restart{Mode: planner.RestartNow},
		Risk:            "brief downtime",
		SuccessCriteria: []string{"nginx active"},
		ExpiresAt:       now.Add(time.Hour).Unix(),
	}
}

func seedPlanRow(t *testing.T, db *sql.DB, incidentID string, plan planner.Plan, status string, withApproval bool) (planID, hash string) {
	t.Helper()
	canonical, err := planner.CanonicalJSON(plan)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha3.Sum256(canonical)
	hash = hex.EncodeToString(sum[:])
	planID = "01JEXECPLAN"
	now := time.Now().Unix()
	if _, err := db.Exec(`INSERT INTO plans(id, incident_id, version, body_json, hash, signature, status, expires_at, created_at)
		VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?)`,
		planID, incidentID, string(canonical), hash, []byte{1}, status, plan.ExpiresAt, now); err != nil {
		t.Fatalf("insert plan: %v", err)
	}
	if withApproval {
		if _, err := db.Exec(`INSERT INTO approvals(plan_id, plan_hash, decision, via, actor, signature, ts)
			VALUES (?, ?, 'approve', 'web', 'admin', ?, ?)`, planID, hash, []byte{1}, now); err != nil {
			t.Fatalf("insert approval: %v", err)
		}
	}
	return planID, hash
}

func setupExecution(t *testing.T, plan planner.Plan, status string, withApproval bool) (ExecuteDeps, *scriptedRunner, string) {
	t.Helper()
	fixture := setupInvestigation(t, nil)
	runner := newScriptedRunner()
	runner.stdoutFor[policy.CanonicalAction(policy.Action{Tool: "read_file", Path: "/etc/nginx/conf.d/app.conf"})] = []byte("old config")
	fixture.deps.SSH = func(_ context.Context, _ ServerTarget, _ []byte) (ActionRunner, io.Closer, error) {
		return runner, nopCloser{}, nil
	}
	deps := ExecuteDeps{
		DB:     fixture.deps.DB,
		MK:     fixture.deps.MK,
		Engine: fixture.deps.Engine,
		SSH:    fixture.deps.SSH,
		Now:    fixture.deps.Now,
	}
	planID, _ := seedPlanRow(t, fixture.deps.DB, fixture.incidentID, plan, status, withApproval)
	return deps, runner, planID
}

func TestExecutePlanSuccess(t *testing.T) {
	now := time.Now()
	content := "server { listen 80; }"
	deps, runner, planID := setupExecution(t, executablePlan(now, content), "approved", true)

	result, err := ExecutePlan(context.Background(), deps, planID)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != executor.StateDone {
		t.Fatalf("state = %s (%s), want done", result.State, result.Reason)
	}
	calls := runner.snapshot()
	if len(calls) != 4 {
		t.Fatalf("got %d calls, want 4 (restart, backup read, write, verify): %+v", len(calls), calls)
	}
	want := []string{"restart_unit", "read_file", "write_file_with_backup", ""}
	for i, c := range calls {
		if c.Tool != want[i] {
			t.Fatalf("call %d tool = %q, want %q", i, c.Tool, want[i])
		}
	}
	if string(calls[2].Content) != content {
		t.Fatalf("write content = %q, want %q", calls[2].Content, content)
	}
	if len(calls[3].Argv) == 0 || calls[3].Argv[0] != "/usr/sbin/nginx" {
		t.Fatalf("verify argv = %v", calls[3].Argv)
	}

	var state string
	if err := deps.DB.QueryRow(`SELECT state FROM executions WHERE plan_id = ?`, planID).Scan(&state); err != nil {
		t.Fatalf("execution not recorded: %v", err)
	}
	if state != "done" {
		t.Fatalf("recorded state = %q", state)
	}

	var planStatus string
	if err := deps.DB.QueryRow(`SELECT status FROM plans WHERE id = ?`, planID).Scan(&planStatus); err != nil {
		t.Fatal(err)
	}
	if planStatus != "done" {
		t.Fatalf("plan status = %q after execution, want done", planStatus)
	}
	if _, err := ExecutePlan(context.Background(), deps, planID); err == nil {
		t.Fatal("an executed plan must not run again")
	}
}

func TestExecutePlanRollsBackOnVerifyFailure(t *testing.T) {
	now := time.Now()
	deps, runner, planID := setupExecution(t, executablePlan(now, "new config"), "approved", true)
	runner.failFor[policy.CanonicalAction(policy.Action{Argv: []string{"/usr/sbin/nginx", "-t"}})] = 1

	result, err := ExecutePlan(context.Background(), deps, planID)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != executor.StateRolledBack {
		t.Fatalf("state = %s (%s), want rolled_back", result.State, result.Reason)
	}
	calls := runner.snapshot()
	last := calls[len(calls)-1]
	if last.Tool != "write_file_with_backup" || string(last.Content) != "old config" {
		t.Fatalf("rollback did not restore the backup: %+v", last)
	}
	var planStatus string
	if err := deps.DB.QueryRow(`SELECT status FROM plans WHERE id = ?`, planID).Scan(&planStatus); err != nil {
		t.Fatal(err)
	}
	if planStatus != "rolled_back" {
		t.Fatalf("plan status = %q, want rolled_back", planStatus)
	}
}

func TestExecutePlanCircuitBreaker(t *testing.T) {
	now := time.Now()
	deps, runner, planID := setupExecution(t, executablePlan(now, "cfg"), "approved", true)
	deps.Breaker = incidents.New(incidents.Options{MaxFailures: 1})
	runner.failFor[policy.CanonicalAction(policy.Action{Argv: []string{"/usr/sbin/nginx", "-t"}})] = 1

	if _, err := ExecutePlan(context.Background(), deps, planID); err != nil {
		t.Fatalf("first execution: %v", err)
	}
	if !deps.Breaker.Open("nginx.service") {
		t.Fatal("a rolled-back execution must open the breaker")
	}
	before := len(runner.snapshot())
	if _, err := ExecutePlan(context.Background(), deps, planID); err == nil {
		t.Fatal("expected the open breaker to refuse execution")
	}
	if len(runner.snapshot()) != before {
		t.Fatal("nothing may run while the breaker is open")
	}
	deps.Breaker.Reset("nginx.service")
	// A terminal plan needs a fresh approval before it can run again.
	if _, err := deps.DB.Exec(`UPDATE plans SET status = 'approved' WHERE id = ?`, planID); err != nil {
		t.Fatal(err)
	}
	if _, err := ExecutePlan(context.Background(), deps, planID); err != nil {
		t.Fatalf("after reset: %v", err)
	}
	if len(runner.snapshot()) == before {
		t.Fatal("execution did not resume after the reset")
	}
}

func TestExecutePlanRefusals(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name         string
		status       string
		withApproval bool
		mutate       func(*planner.Plan)
	}{
		{"not approved", "pending", true, nil},
		{"no approval row", "approved", false, nil},
		{"tampered body", "approved", true, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deps, _, planID := setupExecution(t, executablePlan(now, "cfg"), tt.status, tt.withApproval)
			if tt.name == "tampered body" {
				if _, err := deps.DB.Exec(`UPDATE plans SET body_json = '{"root_cause":"changed"}' WHERE id = ?`, planID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := ExecutePlan(context.Background(), deps, planID); err == nil {
				t.Fatal("expected execution to be refused")
			}
		})
	}
	t.Run("unknown plan", func(t *testing.T) {
		deps, _, _ := setupExecution(t, executablePlan(now, "cfg"), "approved", true)
		if _, err := ExecutePlan(context.Background(), deps, "missing"); err == nil {
			t.Fatal("expected an unknown plan to fail")
		}
	})
}

func TestExecutePlanT2NeedsStepApproval(t *testing.T) {
	now := time.Now()
	plan := executablePlan(now, "cfg")
	plan.Steps = []planner.Step{{
		N: 1, Tier: policy.TierT2,
		Commands: []planner.Command{{Argv: []string{"/usr/bin/apt-get", "install", "-y", "nginx"}}},
		Rollback: "remove the package",
	}}
	deps, runner, planID := setupExecution(t, plan, "approved", true)

	result, err := ExecutePlan(context.Background(), deps, planID)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != executor.StateHalted {
		t.Fatalf("state = %s, want halted without T2 approval", result.State)
	}
	if len(runner.snapshot()) != 0 {
		t.Fatal("T2 command ran without step approval")
	}

	deps.StepApprovals = map[int]bool{1: true}
	// Halted is terminal; the plan must be re-approved for a second attempt.
	if _, err := deps.DB.Exec(`UPDATE plans SET status = 'approved' WHERE id = ?`, planID); err != nil {
		t.Fatal(err)
	}
	result, err = ExecutePlan(context.Background(), deps, planID)
	if err != nil {
		t.Fatalf("execute with approval: %v", err)
	}
	if result.State != executor.StateDone {
		t.Fatalf("state = %s (%s), want done", result.State, result.Reason)
	}
}

func TestExecutePlanRequiresDependencies(t *testing.T) {
	deps, _, planID := setupExecution(t, executablePlan(time.Now(), "cfg"), "approved", true)
	bad := deps
	bad.Engine = nil
	if _, err := ExecutePlan(context.Background(), bad, planID); err == nil {
		t.Fatal("expected nil engine to fail")
	}
	bad = deps
	bad.SSH = nil
	if _, err := ExecutePlan(context.Background(), bad, planID); err == nil {
		t.Fatal("expected nil SSH factory to fail")
	}
}
