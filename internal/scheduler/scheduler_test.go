package scheduler

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/store"
)

const testMigrations = "../../migrations"

func setup(t *testing.T) (*Scheduler, *sql.DB) {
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
		VALUES ('01JINC', ?, 'fp', 'high', 'APPROVED', ?, ?)`, serviceID, now, now); err != nil {
		t.Fatalf("insert incident: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO plans(id, incident_id, version, body_json, hash, signature, status, expires_at, created_at)
		VALUES ('01JPLAN', '01JINC', 1, '{}', ?, ?, 'approved', ?, ?)`,
		fmt.Sprintf("%064d", 0), []byte{1}, now+3600, now); err != nil {
		t.Fatalf("insert plan: %v", err)
	}
	return New(db), db
}

func TestScheduleAndDue(t *testing.T) {
	ctx := context.Background()
	s, _ := setup(t)
	now := time.Unix(1765000000, 0)

	past, err := s.Schedule(ctx, "01JPLAN", now.Add(-time.Minute), "restart")
	if err != nil {
		t.Fatalf("schedule past: %v", err)
	}
	if _, err := s.Schedule(ctx, "01JPLAN", now.Add(time.Hour), "restart"); err != nil {
		t.Fatalf("schedule future: %v", err)
	}

	due, err := s.Due(ctx, now, 0)
	if err != nil {
		t.Fatalf("due: %v", err)
	}
	if len(due) != 1 || due[0].ID != past || due[0].Action != "restart" {
		t.Fatalf("due = %+v, want only task %d", due, past)
	}

	if _, err := s.Schedule(ctx, "", now, "restart"); err == nil {
		t.Fatal("expected an empty plan id to be rejected")
	}
}

func TestRunDueClaimsAndCompletes(t *testing.T) {
	ctx := context.Background()
	s, db := setup(t)
	now := time.Unix(1765000000, 0)
	for i := 0; i < 3; i++ {
		if _, err := s.Schedule(ctx, "01JPLAN", now.Add(-3*time.Minute+time.Duration(i)*time.Minute), "restart"); err != nil {
			t.Fatal(err)
		}
	}

	var order []int64
	ran, err := s.RunDue(ctx, now, func(_ context.Context, task Task) error {
		order = append(order, task.ID)
		return nil
	})
	if err != nil {
		t.Fatalf("run due: %v", err)
	}
	if ran != 3 || len(order) != 3 {
		t.Fatalf("ran = %d, order = %v", ran, order)
	}
	for i := 1; i < len(order); i++ {
		if order[i-1] >= order[i] {
			t.Fatalf("tasks did not run oldest first: %v", order)
		}
	}

	var pending int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schedules WHERE status = 'pending'`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("pending = %d, want 0", pending)
	}

	ran, err = s.RunDue(ctx, now, func(context.Context, Task) error {
		t.Fatal("a completed task must never run twice")
		return nil
	})
	if err != nil || ran != 0 {
		t.Fatalf("second run = %d, %v", ran, err)
	}
}

func TestRunDueMarksFailure(t *testing.T) {
	ctx := context.Background()
	s, db := setup(t)
	now := time.Unix(1765000000, 0)
	id, err := s.Schedule(ctx, "01JPLAN", now.Add(-time.Minute), "restart")
	if err != nil {
		t.Fatal(err)
	}
	ran, err := s.RunDue(ctx, now, func(context.Context, Task) error { return fmt.Errorf("ssh down") })
	if err == nil || ran != 0 {
		t.Fatalf("run due = %d, %v; want 0 and an error", ran, err)
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM schedules WHERE id = ?`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "failed" {
		t.Fatalf("status = %q, want failed", status)
	}
	if _, err := s.RunDue(ctx, now, nil); err == nil {
		t.Fatal("expected a nil executor to be rejected")
	}
}

func TestDailyWindow(t *testing.T) {
	day := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	at := func(hour, minute int) time.Time {
		return day.Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute)
	}
	tests := []struct {
		name   string
		window DailyWindow
		at     time.Time
		want   bool
	}{
		{"inside", DailyWindow{2 * time.Hour, 4 * time.Hour}, at(3, 0), true},
		{"start boundary", DailyWindow{2 * time.Hour, 4 * time.Hour}, at(2, 0), true},
		{"end boundary", DailyWindow{2 * time.Hour, 4 * time.Hour}, at(4, 0), false},
		{"before", DailyWindow{2 * time.Hour, 4 * time.Hour}, at(1, 59), false},
		{"after", DailyWindow{2 * time.Hour, 4 * time.Hour}, at(5, 0), false},
		{"overnight late", DailyWindow{22 * time.Hour, 2 * time.Hour}, at(23, 30), true},
		{"overnight early", DailyWindow{22 * time.Hour, 2 * time.Hour}, at(1, 0), true},
		{"overnight gap", DailyWindow{22 * time.Hour, 2 * time.Hour}, at(12, 0), false},
		{"zero window is invalid", DailyWindow{3 * time.Hour, 3 * time.Hour}, at(3, 0), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.window.Contains(tt.at); got != tt.want {
				t.Fatalf("Contains(%s) = %v, want %v", tt.at, got, tt.want)
			}
		})
	}
}
