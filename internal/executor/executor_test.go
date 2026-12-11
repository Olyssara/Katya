package executor

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/planner"
	"github.com/ClayzaAubert/Katya/internal/policy"
)

type call struct {
	action policy.Action
}

type fakeRunner struct {
	calls   []call
	exitFor map[string]int
	errFor  map[string]error
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{exitFor: map[string]int{}, errFor: map[string]error{}}
}

func (f *fakeRunner) Run(_ context.Context, a policy.Action) (Output, error) {
	key := policy.CanonicalAction(a)
	f.calls = append(f.calls, call{action: a})
	if err, ok := f.errFor[key]; ok {
		return Output{}, err
	}
	return Output{ExitCode: f.exitFor[key]}, nil
}

type fakeBackup struct {
	backups  []string
	restores []string
	failNext bool
}

func (f *fakeBackup) Backup(_ context.Context, path string) (string, error) {
	if f.failNext {
		return "", fmt.Errorf("disk full")
	}
	ref := "backup:" + path
	f.backups = append(f.backups, ref)
	return ref, nil
}

func (f *fakeBackup) Restore(_ context.Context, ref string) error {
	if f.failNext {
		return fmt.Errorf("restore failed")
	}
	f.restores = append(f.restores, ref)
	return nil
}

func testPlan(now time.Time) planner.Plan {
	return planner.Plan{
		Timeline:  planner.Timeline{FirstSeen: now.Add(-time.Hour).Unix()},
		RootCause: "bad vhost",
		Evidence:  []string{"journal: invalid directive"},
		Steps: []planner.Step{
			{N: 1, Tier: policy.TierT1, Commands: []planner.Command{
				{Tool: "restart_unit", Unit: "nginx.service"},
			}},
			{N: 2, Tier: policy.TierT1, Commands: []planner.Command{
				{Tool: "write_file_with_backup", Path: "/etc/nginx/conf.d/app.conf", Size: 100},
			}, Verify: []planner.Command{
				{Argv: []string{"/usr/sbin/nginx", "-t"}},
			}, Rollback: "restore backup"},
		},
		Restart:         planner.Restart{Mode: planner.RestartNow},
		Risk:            "low",
		SuccessCriteria: []string{"nginx active"},
		ExpiresAt:       now.Add(time.Hour).Unix(),
	}
}

func testOptions(t *testing.T, plan planner.Plan, now time.Time) Options {
	t.Helper()
	return Options{
		Engine:       policy.New(),
		Plan:         plan,
		ApprovedHash: "approved-hash",
		PolicyContext: policy.Context{
			MonitoredUnits: []string{"nginx.service"},
		},
		Runner: newFakeRunner(),
		Backup: &fakeBackup{},
		Now:    now,
	}
}

func TestExecuteHappyPath(t *testing.T) {
	now := time.Now()
	opts := testOptions(t, testPlan(now), now)
	runner := opts.Runner.(*fakeRunner)
	backup := opts.Backup.(*fakeBackup)

	result, err := Execute(context.Background(), opts)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != StateDone {
		t.Fatalf("state = %s (%s), want done", result.State, result.Reason)
	}
	if len(runner.calls) != 3 {
		t.Fatalf("ran %d commands, want 3 (restart, write, verify)", len(runner.calls))
	}
	if len(backup.backups) != 1 || backup.backups[0] != "backup:/etc/nginx/conf.d/app.conf" {
		t.Fatalf("backups = %v, want one backup of the config", backup.backups)
	}
	if len(backup.restores) != 0 {
		t.Fatalf("unexpected restores: %v", backup.restores)
	}
}

type streamingFakeRunner struct {
	fakeRunner
}

func (s *streamingFakeRunner) RunStream(ctx context.Context, a policy.Action, stream func(kind string, chunk []byte)) (Output, error) {
	stream("stdout", []byte("live output"))
	return s.Run(ctx, a)
}

func TestExecuteStreamsWhenObserved(t *testing.T) {
	now := time.Now()
	opts := testOptions(t, testPlan(now), now)
	base := opts.Runner.(*fakeRunner)
	opts.Runner = &streamingFakeRunner{fakeRunner: *base}
	var observed []string
	opts.Observe = func(step int, stream string, chunk []byte) {
		observed = append(observed, fmt.Sprintf("%d:%s:%s", step, stream, chunk))
	}
	result, err := Execute(context.Background(), opts)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != StateDone {
		t.Fatalf("state = %s (%s)", result.State, result.Reason)
	}
	if len(observed) != 3 || !strings.Contains(observed[0], "live output") {
		t.Fatalf("observed = %v, want one chunk per command", observed)
	}
}

func TestExecuteHaltsOnDeniedAction(t *testing.T) {
	now := time.Now()
	expired := testPlan(now)
	expired.ExpiresAt = now.Add(-time.Minute).Unix()
	opts := testOptions(t, expired, now)

	result, err := Execute(context.Background(), opts)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != StateHalted {
		t.Fatalf("state = %s, want halted", result.State)
	}
	if len(opts.Runner.(*fakeRunner).calls) != 0 {
		t.Fatal("no command may run when the plan is not approved")
	}
}

func TestExecuteHaltsOnT2WithoutStepApproval(t *testing.T) {
	now := time.Now()
	plan := testPlan(now)
	plan.Steps = []planner.Step{{
		N: 1, Tier: policy.TierT2, Commands: []planner.Command{
			{Argv: []string{"/usr/bin/apt-get", "install", "-y", "nginx"}},
		}, Rollback: "remove package",
	}}
	opts := testOptions(t, plan, now)

	result, err := Execute(context.Background(), opts)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != StateHalted {
		t.Fatalf("state = %s, want halted", result.State)
	}

	opts.StepApprovals = map[int]bool{1: true}
	result, err = Execute(context.Background(), opts)
	if err != nil {
		t.Fatalf("execute with approval: %v", err)
	}
	if result.State != StateDone {
		t.Fatalf("state = %s (%s), want done", result.State, result.Reason)
	}
}

func TestExecuteRollsBackOnCommandFailure(t *testing.T) {
	now := time.Now()
	opts := testOptions(t, testPlan(now), now)
	backup := opts.Backup.(*fakeBackup)
	// Fail the verification command so the completed write step rolls back.
	opts.Runner.(*fakeRunner).exitFor[policy.CanonicalAction(policy.Action{
		Argv: []string{"/usr/sbin/nginx", "-t"},
	})] = 1

	result, err := Execute(context.Background(), opts)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != StateRolledBack {
		t.Fatalf("state = %s (%s), want rolled_back", result.State, result.Reason)
	}
	if len(backup.restores) != 1 || backup.restores[0] != "backup:/etc/nginx/conf.d/app.conf" {
		t.Fatalf("restores = %v, want the config backup", backup.restores)
	}
}

func TestExecuteRollsBackOnRunnerError(t *testing.T) {
	now := time.Now()
	opts := testOptions(t, testPlan(now), now)
	opts.Runner.(*fakeRunner).errFor[policy.CanonicalAction(policy.Action{
		Tool: "restart_unit", Unit: "nginx.service",
	})] = fmt.Errorf("ssh connection lost")

	result, err := Execute(context.Background(), opts)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != StateRolledBack {
		t.Fatalf("state = %s (%s), want rolled_back", result.State, result.Reason)
	}
}

func TestExecuteFailsWhenRollbackFails(t *testing.T) {
	now := time.Now()
	opts := testOptions(t, testPlan(now), now)
	opts.Runner.(*fakeRunner).exitFor[policy.CanonicalAction(policy.Action{
		Argv: []string{"/usr/sbin/nginx", "-t"},
	})] = 1
	// The backup succeeds but the restore fails.
	opts.Backup = &restoreFailingBackup{}

	result, err := Execute(context.Background(), opts)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != StateFailed {
		t.Fatalf("state = %s (%s), want failed", result.State, result.Reason)
	}
}

type restoreFailingBackup struct{}

func (restoreFailingBackup) Backup(_ context.Context, path string) (string, error) {
	return "backup:" + path, nil
}
func (restoreFailingBackup) Restore(_ context.Context, _ string) error {
	return fmt.Errorf("restore failed")
}

func TestExecuteKillSwitch(t *testing.T) {
	now := time.Now()
	opts := testOptions(t, testPlan(now), now)
	opts.PolicyContext.KillSwitch = true

	result, err := Execute(context.Background(), opts)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != StateHalted {
		t.Fatalf("state = %s, want halted", result.State)
	}
	if len(opts.Runner.(*fakeRunner).calls) != 0 {
		t.Fatal("kill switch must prevent every command")
	}
}

func TestExecuteRequiresBackupForWrites(t *testing.T) {
	now := time.Now()
	opts := testOptions(t, testPlan(now), now)
	opts.Backup = nil

	result, err := Execute(context.Background(), opts)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.State != StateFailed {
		t.Fatalf("state = %s (%s), want failed", result.State, result.Reason)
	}
}
