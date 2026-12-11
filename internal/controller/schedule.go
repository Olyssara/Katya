package controller

import (
	"context"
	"database/sql"
	"log/slog"
	"time"

	"github.com/ClayzaAubert/Katya/internal/scheduler"
)

// runScheduler executes due scheduled tasks until ctx is cancelled.
func runScheduler(ctx context.Context, db *sql.DB, exec *ExecutorRunner, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	sched := scheduler.New(db)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := runDueSchedules(ctx, sched, exec, now); err != nil {
				slog.Error("scheduled task failed", "error", err)
			}
		}
	}
}

// runDueSchedules executes every due task once, each by running its plan.
func runDueSchedules(ctx context.Context, sched *scheduler.Scheduler, exec *ExecutorRunner, now time.Time) error {
	_, err := sched.RunDue(ctx, now, func(ctx context.Context, task scheduler.Task) error {
		_, err := ExecutePlan(ctx, exec.deps, task.PlanID)
		return err
	})
	return err
}
