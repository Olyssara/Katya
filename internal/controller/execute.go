package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha3"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/ClayzaAubert/Katya/internal/executor"
	"github.com/ClayzaAubert/Katya/internal/incidents"
	"github.com/ClayzaAubert/Katya/internal/planner"
	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/sshx"
	"github.com/ClayzaAubert/Katya/internal/store"
)

// ExecuteDeps wires one approved-plan execution.
type ExecuteDeps struct {
	DB            *sql.DB
	MK            []byte
	Engine        *policy.Engine
	SSH           SSHFactory
	Breaker       *incidents.Tracker
	Observe       func(step int, stream string, chunk []byte)
	Now           func() time.Time
	StepApprovals map[int]bool
}

type sshPlanRunner struct{ runner ActionRunner }

func toExecutorOutput(out sshx.Output) executor.Output {
	return executor.Output{ExitCode: out.ExitCode, Stdout: out.Stdout, Stderr: out.Stderr}
}

func (r sshPlanRunner) Run(ctx context.Context, a policy.Action) (executor.Output, error) {
	out, err := r.runner.RunAction(ctx, a, sshx.Limits{})
	if err != nil {
		return executor.Output{}, err
	}
	return toExecutorOutput(out), nil
}

// actionStreamer is implemented by sshx.Client.
type actionStreamer interface {
	RunActionStream(ctx context.Context, a policy.Action, limits sshx.Limits, stream sshx.StreamFunc) (sshx.Output, error)
}

func (r sshPlanRunner) RunStream(ctx context.Context, a policy.Action, stream func(kind string, chunk []byte)) (executor.Output, error) {
	streamer, ok := r.runner.(actionStreamer)
	if !ok {
		return r.Run(ctx, a)
	}
	out, err := streamer.RunActionStream(ctx, a, sshx.Limits{}, func(kind string, chunk []byte) {
		stream(kind, chunk)
	})
	if err != nil {
		return executor.Output{}, err
	}
	return toExecutorOutput(out), nil
}

type backupEntry struct {
	Path    string
	Content []byte
}

// sshBackuper snapshots remote files in memory for the duration of one
// execution and restores them on rollback.
type sshBackuper struct {
	runner  ActionRunner
	mu      sync.Mutex
	backups map[string]backupEntry
}

func newSSHBackuper(runner ActionRunner) *sshBackuper {
	return &sshBackuper{runner: runner, backups: make(map[string]backupEntry)}
}

func (b *sshBackuper) Backup(ctx context.Context, path string) (string, error) {
	out, err := b.runner.RunAction(ctx, policy.Action{Tool: "read_file", Path: path}, sshx.Limits{})
	if err != nil {
		return "", fmt.Errorf("backup %s: %w", path, err)
	}
	if out.ExitCode != 0 {
		return "", fmt.Errorf("backup %s: read exited %d", path, out.ExitCode)
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("backup ref: %w", err)
	}
	ref := hex.EncodeToString(random)
	b.mu.Lock()
	b.backups[ref] = backupEntry{Path: path, Content: append([]byte(nil), out.Stdout...)}
	b.mu.Unlock()
	return ref, nil
}

func (b *sshBackuper) Restore(ctx context.Context, ref string) error {
	b.mu.Lock()
	entry, ok := b.backups[ref]
	b.mu.Unlock()
	if !ok {
		return fmt.Errorf("unknown backup ref %q", ref)
	}
	out, err := b.runner.RunAction(ctx, policy.Action{
		Tool:    "write_file_with_backup",
		Path:    entry.Path,
		Size:    int64(len(entry.Content)),
		Content: entry.Content,
	}, sshx.Limits{})
	if err != nil {
		return fmt.Errorf("restore %s: %w", entry.Path, err)
	}
	if out.ExitCode != 0 {
		return fmt.Errorf("restore %s: write exited %d", entry.Path, out.ExitCode)
	}
	return nil
}

// ExecutePlan runs an approved plan and records the execution.
func ExecutePlan(ctx context.Context, deps ExecuteDeps, planID string) (executor.Result, error) {
	switch {
	case deps.DB == nil:
		return executor.Result{}, fmt.Errorf("controller: nil database")
	case len(deps.MK) == 0:
		return executor.Result{}, fmt.Errorf("controller: vault is not unlocked")
	case deps.Engine == nil:
		return executor.Result{}, fmt.Errorf("controller: nil policy engine")
	case deps.SSH == nil:
		return executor.Result{}, fmt.Errorf("controller: nil SSH factory")
	}
	now := time.Now
	if deps.Now != nil {
		now = deps.Now
	}

	var (
		body, hash, status string
		expiresAt          int64
		server             ServerTarget
		unit               string
		secretID           sql.NullInt64
	)
	err := deps.DB.QueryRowContext(ctx, `
		SELECT p.body_json, p.hash, p.status, p.expires_at,
		       s.id, s.host, s.port, s.ssh_user, s.auth_method, COALESCE(s.host_key_fp, ''), sv.unit, s.secret_id
		FROM plans p
		JOIN incidents i ON i.id = p.incident_id
		JOIN services sv ON sv.id = i.service_id
		JOIN servers s ON s.id = sv.server_id
		WHERE p.id = ?`, planID,
	).Scan(&body, &hash, &status, &expiresAt,
		&server.ID, &server.Host, &server.Port, &server.User, &server.AuthMethod,
		&server.HostKeyFP, &unit, &secretID)
	if errors.Is(err, sql.ErrNoRows) {
		return executor.Result{}, fmt.Errorf("controller: plan %s not found", planID)
	}
	if err != nil {
		return executor.Result{}, fmt.Errorf("controller: load plan %s: %w", planID, err)
	}
	if status != "approved" {
		return executor.Result{}, fmt.Errorf("controller: plan %s is %s, not approved", planID, status)
	}
	if server.HostKeyFP == "" {
		return executor.Result{}, fmt.Errorf("controller: server %d has no pinned host key", server.ID)
	}
	if deps.Breaker != nil && !deps.Breaker.Allow(unit) {
		return executor.Result{}, fmt.Errorf("controller: circuit breaker is open for %s; an admin must reset it", unit)
	}

	var approvals int
	if err := deps.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM approvals
		 WHERE plan_id = ? AND plan_hash = ? AND decision IN ('approve', 'approve_note')`,
		planID, hash,
	).Scan(&approvals); err != nil {
		return executor.Result{}, fmt.Errorf("controller: check approval: %w", err)
	}
	if approvals == 0 {
		return executor.Result{}, fmt.Errorf("controller: plan %s has no approval bound to its hash", planID)
	}

	sum := sha3.Sum256([]byte(body))
	if hex.EncodeToString(sum[:]) != hash {
		return executor.Result{}, fmt.Errorf("controller: plan %s body does not match its hash", planID)
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	var plan planner.Plan
	if err := dec.Decode(&plan); err != nil {
		return executor.Result{}, fmt.Errorf("controller: decode plan %s: %w", planID, err)
	}

	var credential []byte
	if secretID.Valid {
		credential, err = readSecret(ctx, deps.DB, deps.MK, secretID.Int64)
		if err != nil {
			return executor.Result{}, err
		}
		defer clear(credential)
	}

	runner, closer, err := deps.SSH(ctx, server, credential)
	if err != nil {
		return executor.Result{}, fmt.Errorf("controller: connect to server %d: %w", server.ID, err)
	}
	defer func() { _ = closer.Close() }()

	pctx := policy.Context{
		MonitoredUnits: []string{unit},
		PlanUnits:      plan.PlanUnits(),
		PlanExpires:    time.Unix(expiresAt, 0),
		Now:            now(),
	}
	started := now()
	result, err := executor.Execute(ctx, executor.Options{
		Engine:        deps.Engine,
		Plan:          plan,
		ApprovedHash:  hash,
		PolicyContext: pctx,
		StepApprovals: deps.StepApprovals,
		Runner:        sshPlanRunner{runner: runner},
		Backup:        newSSHBackuper(runner),
		Observe:       deps.Observe,
		Now:           started,
	})
	if err != nil {
		return result, err
	}
	if deps.Breaker != nil &&
		(result.State == executor.StateRolledBack || result.State == executor.StateFailed) {
		deps.Breaker.RecordFailure(unit)
	}

	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return result, fmt.Errorf("controller: execution id: %w", err)
	}
	payload, err := json.Marshal(result)
	if err != nil {
		return result, fmt.Errorf("controller: encode execution: %w", err)
	}
	execID := hex.EncodeToString(random)
	tx, err := deps.DB.BeginTx(ctx, nil)
	if err != nil {
		return result, fmt.Errorf("controller: begin execution record: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO executions(id, plan_id, state, dry_run, started_at, ended_at, result)
		 VALUES (?, ?, ?, 0, ?, ?, ?)`,
		execID, planID, string(result.State), started.Unix(), now().Unix(), string(payload),
	); err != nil {
		return result, fmt.Errorf("controller: record execution: %w", err)
	}
	// The plan is terminal once it has run: it must not be executable again.
	if _, err := tx.ExecContext(ctx,
		`UPDATE plans SET status = ? WHERE id = ? AND status = 'approved'`,
		string(result.State), planID,
	); err != nil {
		return result, fmt.Errorf("controller: update plan status: %w", err)
	}
	if _, err := store.AppendAudit(ctx, tx, store.AuditEntry{
		TS: now().Unix(), Actor: "controller", Action: "plan.execute", Target: planID,
		Detail: fmt.Sprintf(`{"execution":%q,"state":%q}`, execID, result.State),
	}); err != nil {
		return result, err
	}
	if err := tx.Commit(); err != nil {
		return result, fmt.Errorf("controller: commit execution record: %w", err)
	}
	return result, nil
}

// Publisher receives live dashboard events.
type Publisher interface {
	SendEvent(topic, data string)
}

// ExecutorRunner adapts ExecutePlan for the dashboard.
type ExecutorRunner struct {
	deps      ExecuteDeps
	publisher Publisher
}

// NewExecutor wires the executor with production adapters.
func NewExecutor(db *sql.DB, mk []byte, engine *policy.Engine, publisher Publisher) *ExecutorRunner {
	if engine == nil {
		engine = policy.New()
	}
	return &ExecutorRunner{deps: ExecuteDeps{
		DB:      db,
		MK:      mk,
		Engine:  engine,
		SSH:     defaultSSHFactory,
		Breaker: incidents.New(incidents.Options{}),
		Now:     time.Now,
	}, publisher: publisher}
}

// Execute runs one approved plan and returns its final state and reason.
func (r *ExecutorRunner) Execute(ctx context.Context, planID string, stepApprovals map[int]bool) (string, string, error) {
	deps := r.deps
	deps.StepApprovals = stepApprovals
	if r.publisher != nil {
		deps.Observe = func(step int, stream string, chunk []byte) {
			payload, err := json.Marshal(map[string]any{"step": step, "stream": stream, "chunk": string(chunk)})
			if err != nil {
				return
			}
			r.publisher.SendEvent("plan:"+planID, string(payload))
		}
	}
	result, err := ExecutePlan(ctx, deps, planID)
	if err != nil {
		return "", "", err
	}
	return string(result.State), result.Reason, nil
}
