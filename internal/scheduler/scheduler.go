// Package scheduler queues approved follow-up actions (for example a restart)
// for a later time and runs them when due. See docs/architecture.md.
package scheduler

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Task is one due schedule.
type Task struct {
	ID     int64
	PlanID string
	RunAt  time.Time
	Action string
}

// Scheduler owns the schedules table.
type Scheduler struct {
	db *sql.DB
}

// New creates a scheduler backed by db.
func New(db *sql.DB) *Scheduler {
	return &Scheduler{db: db}
}

// Schedule queues an action for a plan.
func (s *Scheduler) Schedule(ctx context.Context, planID string, runAt time.Time, action string) (int64, error) {
	if planID == "" {
		return 0, fmt.Errorf("scheduler: plan id is required")
	}
	if action == "" {
		action = "restart"
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO schedules(plan_id, run_at, action, status) VALUES (?, ?, ?, 'pending')`,
		planID, runAt.Unix(), action)
	if err != nil {
		return 0, fmt.Errorf("scheduler: insert: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("scheduler: insert id: %w", err)
	}
	return id, nil
}

// Due returns pending tasks whose time has come, oldest first.
func (s *Scheduler) Due(ctx context.Context, now time.Time, limit int) ([]Task, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, plan_id, run_at, action FROM schedules
		 WHERE status = 'pending' AND run_at <= ?
		 ORDER BY run_at, id LIMIT ?`, now.Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("scheduler: due: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var tasks []Task
	for rows.Next() {
		var task Task
		var runAt int64
		if err := rows.Scan(&task.ID, &task.PlanID, &runAt, &task.Action); err != nil {
			return nil, fmt.Errorf("scheduler: scan: %w", err)
		}
		task.RunAt = time.Unix(runAt, 0)
		tasks = append(tasks, task)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("scheduler: rows: %w", err)
	}
	return tasks, nil
}

// RunDue executes every due task with exec. A task is claimed before it runs,
// so a second call can never execute it twice. The first failure stops the
// loop and is returned.
func (s *Scheduler) RunDue(ctx context.Context, now time.Time, exec func(context.Context, Task) error) (int, error) {
	if exec == nil {
		return 0, fmt.Errorf("scheduler: nil executor")
	}
	tasks, err := s.Due(ctx, now, 0)
	if err != nil {
		return 0, err
	}
	ran := 0
	for _, task := range tasks {
		res, err := s.db.ExecContext(ctx,
			`UPDATE schedules SET status = 'running' WHERE id = ? AND status = 'pending'`, task.ID)
		if err != nil {
			return ran, fmt.Errorf("scheduler: claim task %d: %w", task.ID, err)
		}
		claimed, err := res.RowsAffected()
		if err != nil || claimed != 1 {
			continue // another run claimed it
		}
		if err := exec(ctx, task); err != nil {
			if _, markErr := s.db.ExecContext(ctx,
				`UPDATE schedules SET status = 'failed' WHERE id = ?`, task.ID); markErr != nil {
				return ran, fmt.Errorf("scheduler: task %d failed (%v) and could not be marked: %w", task.ID, err, markErr)
			}
			return ran, fmt.Errorf("scheduler: task %d: %w", task.ID, err)
		}
		if _, err := s.db.ExecContext(ctx,
			`UPDATE schedules SET status = 'done' WHERE id = ?`, task.ID); err != nil {
			return ran, fmt.Errorf("scheduler: complete task %d: %w", task.ID, err)
		}
		ran++
	}
	return ran, nil
}

// DailyWindow is a recurring maintenance window as offsets from midnight.
// Start > End wraps past midnight (for example 22:00 to 02:00).
type DailyWindow struct {
	Start time.Duration
	End   time.Duration
}

// Valid reports whether the window has a non-zero length.
func (w DailyWindow) Valid() bool {
	return w.Start != w.End
}

// Contains reports whether at falls inside the window.
func (w DailyWindow) Contains(at time.Time) bool {
	if !w.Valid() {
		return false
	}
	midnight := time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, at.Location())
	offset := at.Sub(midnight)
	if w.Start < w.End {
		return offset >= w.Start && offset < w.End
	}
	return offset >= w.Start || offset < w.End
}
