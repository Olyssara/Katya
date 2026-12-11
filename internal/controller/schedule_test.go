package controller

import (
	"context"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/scheduler"
)

func TestRunDueSchedules(t *testing.T) {
	now := time.Now()
	deps, runner, planID := setupExecution(t, executablePlan(now, "cfg"), "approved", true)
	exec := &ExecutorRunner{deps: deps}
	sched := scheduler.New(deps.DB)
	if _, err := sched.Schedule(context.Background(), planID, now.Add(-time.Minute), "restart"); err != nil {
		t.Fatalf("schedule: %v", err)
	}

	if err := runDueSchedules(context.Background(), sched, exec, now); err != nil {
		t.Fatalf("run due: %v", err)
	}
	if len(runner.snapshot()) == 0 {
		t.Fatal("the scheduled plan did not run")
	}
	var status string
	if err := deps.DB.QueryRow(`SELECT status FROM schedules`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "done" {
		t.Fatalf("schedule status = %q, want done", status)
	}
}

func TestRunDueSchedulesMarksFailure(t *testing.T) {
	now := time.Now()
	// A pending plan cannot be executed, so the task must fail.
	deps, _, planID := setupExecution(t, executablePlan(now, "cfg"), "pending", false)
	exec := &ExecutorRunner{deps: deps}
	sched := scheduler.New(deps.DB)
	if _, err := sched.Schedule(context.Background(), planID, now.Add(-time.Minute), "restart"); err != nil {
		t.Fatalf("schedule: %v", err)
	}
	if err := runDueSchedules(context.Background(), sched, exec, now); err == nil {
		t.Fatal("expected a failing scheduled plan to return an error")
	}
	var status string
	if err := deps.DB.QueryRow(`SELECT status FROM schedules`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "failed" {
		t.Fatalf("schedule status = %q, want failed", status)
	}
}
