// Package executor runs an approved plan step by step: backup, run, verify,
// and roll back completed steps on failure. Every command is re-evaluated by
// the policy engine; nothing outside the approved plan runs.
package executor

import (
	"context"
	"fmt"
	"time"

	"github.com/ClayzaAubert/Katya/internal/planner"
	"github.com/ClayzaAubert/Katya/internal/policy"
)

// Output is the result of one command.
type Output struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// Runner executes a policy-allowed action (SSH in production, a fake in tests).
type Runner interface {
	Run(ctx context.Context, a policy.Action) (Output, error)
}

// StreamRunner is a Runner that can report output while a command runs.
type StreamRunner interface {
	RunStream(ctx context.Context, a policy.Action, stream func(kind string, chunk []byte)) (Output, error)
}

// Backuper snapshots files before mutation and restores them on rollback.
type Backuper interface {
	Backup(ctx context.Context, path string) (ref string, err error)
	Restore(ctx context.Context, ref string) error
}

// State is the final executor state.
type State string

const (
	// StateDone means every step ran and verified.
	StateDone State = "done"
	// StateRolledBack means a failure triggered rollback of completed steps.
	StateRolledBack State = "rolled_back"
	// StateHalted means policy refused an action or the plan was invalid.
	StateHalted State = "halted"
	// StateFailed means rollback itself failed; a human must intervene.
	StateFailed State = "failed"
)

// CommandOutcome records one executed command.
type CommandOutcome struct {
	Action   string
	ExitCode int
	Verify   bool
}

// StepResult records one step.
type StepResult struct {
	Step      int
	Commands  []CommandOutcome
	BackupRef string
	RolledBack bool
}

// Result is the outcome of Execute.
type Result struct {
	State  State
	Steps  []StepResult
	Reason string
}

// Options configures Execute. PolicyContext supplies MonitoredUnits and any
// other ambient state; plan-derived fields are filled in by Execute.
type Options struct {
	Engine        *policy.Engine
	Plan          planner.Plan
	ApprovedHash  string
	PolicyContext policy.Context
	StepApprovals map[int]bool
	Runner        Runner
	Backup        Backuper
	// Observe receives live output when Runner is a StreamRunner.
	Observe func(step int, stream string, chunk []byte)
	Now     time.Time
}

// run uses streaming when an observer is attached and the runner supports it.
func (o Options) run(ctx context.Context, action policy.Action, step int) (Output, error) {
	if o.Observe != nil {
		if streaming, ok := o.Runner.(StreamRunner); ok {
			return streaming.RunStream(ctx, action, func(kind string, chunk []byte) {
				o.Observe(step, kind, chunk)
			})
		}
	}
	return o.Runner.Run(ctx, action)
}

// Execute runs the plan. It never runs a command the policy engine denies.
func Execute(ctx context.Context, opts Options) (Result, error) {
	if opts.Engine == nil {
		return Result{}, fmt.Errorf("executor: nil policy engine")
	}
	if opts.Runner == nil {
		return Result{}, fmt.Errorf("executor: nil runner")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	pc := opts.PolicyContext
	pc.Mode = policy.ModeBuild
	pc.PlanHash = opts.ApprovedHash
	pc.ApprovedHash = opts.ApprovedHash
	pc.PlanActions = opts.Plan.PlanActions()
	pc.PlanUnits = opts.Plan.PlanUnits()
	pc.PlanExpires = time.Unix(opts.Plan.ExpiresAt, 0)
	pc.Now = now

	result := Result{State: StateDone}
	for _, step := range opts.Plan.Steps {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		pc.StepApproved = opts.StepApprovals[step.N]
		stepResult := StepResult{Step: step.N}

		for _, cmd := range step.Commands {
			action := cmd.Action()
			decision := opts.Engine.Evaluate(action, pc)
			if !decision.Allow {
				result.State = StateHalted
				result.Reason = fmt.Sprintf("step %d refused: %s", step.N, decision.Reason)
				result.Steps = append(result.Steps, stepResult)
				return result, nil
			}

			if action.Tool == "write_file_with_backup" && action.Path != "" {
				if opts.Backup == nil {
					result.State = StateFailed
					result.Reason = "backup backend is required for file mutations"
					result.Steps = append(result.Steps, stepResult)
					return result, nil
				}
				ref, err := opts.Backup.Backup(ctx, action.Path)
				if err != nil {
					result.State = StateFailed
					result.Reason = fmt.Sprintf("step %d backup failed: %v", step.N, err)
					result.Steps = append(result.Steps, stepResult)
					return result, nil
				}
				stepResult.BackupRef = ref
			}

			out, err := opts.run(ctx, action, step.N)
			if err != nil {
				return rollback(ctx, opts, &result, stepResult, fmt.Sprintf("step %d command failed: %v", step.N, err))
			}
			stepResult.Commands = append(stepResult.Commands, CommandOutcome{
				Action: policy.CanonicalAction(action), ExitCode: out.ExitCode,
			})
			if out.ExitCode != 0 {
				return rollback(ctx, opts, &result, stepResult, fmt.Sprintf("step %d exited %d", step.N, out.ExitCode))
			}
		}

		for _, verify := range step.Verify {
			action := verify.Action()
			decision := opts.Engine.Evaluate(action, pc)
			if !decision.Allow {
				result.State = StateHalted
				result.Reason = fmt.Sprintf("step %d verification refused: %s", step.N, decision.Reason)
				result.Steps = append(result.Steps, stepResult)
				return result, nil
			}
			out, err := opts.run(ctx, action, step.N)
			if err != nil {
				return rollback(ctx, opts, &result, stepResult, fmt.Sprintf("step %d verification failed: %v", step.N, err))
			}
			stepResult.Commands = append(stepResult.Commands, CommandOutcome{
				Action: policy.CanonicalAction(action), ExitCode: out.ExitCode, Verify: true,
			})
			if out.ExitCode != 0 {
				return rollback(ctx, opts, &result, stepResult, fmt.Sprintf("step %d verification exited %d", step.N, out.ExitCode))
			}
		}
		result.Steps = append(result.Steps, stepResult)
	}
	return result, nil
}

// rollback restores backups of every touched step in reverse order, including
// the failing step: its command may have failed midway through a write.
func rollback(ctx context.Context, opts Options, result *Result, failed StepResult, reason string) (Result, error) {
	result.Reason = reason
	result.State = StateRolledBack
	result.Steps = append(result.Steps, failed)
	for i := len(result.Steps) - 1; i >= 0; i-- {
		step := &result.Steps[i]
		if step.BackupRef == "" {
			continue
		}
		if err := opts.Backup.Restore(ctx, step.BackupRef); err != nil {
			result.State = StateFailed
			result.Reason = fmt.Sprintf("%s; rollback of step %d failed: %v", reason, step.Step, err)
			return *result, nil
		}
		step.RolledBack = true
	}
	return *result, nil
}
