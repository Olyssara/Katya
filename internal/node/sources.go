package node

import (
	"context"
	"time"
)

const (
	defaultHealthInterval   = time.Minute
	defaultResourceInterval = time.Minute
	defaultResourceUnit     = "host"
)

// startFailureSources feeds one channel from the watcher, health checks and
// the resource sampler. It returns nil when nothing is configured.
func startFailureSources(ctx context.Context, cfg Config) <-chan Failure {
	ch := make(chan Failure, 16)
	started := false
	if cfg.Watcher != nil {
		started = true
		watcher := cfg.Watcher
		go func() { _ = watcher.Watch(ctx, ch) }()
	}
	if len(cfg.HealthChecks) > 0 {
		started = true
		go healthLoop(ctx, cfg.HealthChecks, cfg.HealthInterval, ch)
	}
	if cfg.ResourceLimits != (ResourceLimits{}) {
		started = true
		go resourceLoop(ctx, cfg.ResourceRunner, cfg.ResourceLimits, cfg.ResourceInterval, cfg.ResourceUnit, ch)
	}
	if !started {
		return nil
	}
	return ch
}

// healthLoop runs every check on each tick and reports failures.
func healthLoop(ctx context.Context, checks []HealthCheck, interval time.Duration, out chan<- Failure) {
	if interval <= 0 {
		interval = defaultHealthInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case at := <-ticker.C:
			for _, result := range RunHealthChecks(ctx, checks) {
				if result.OK {
					continue
				}
				unit := "host"
				for _, check := range checks {
					if check.ID == result.CheckID {
						unit = check.Unit
					}
				}
				select {
				case out <- result.Failure(unit, at):
				case <-ctx.Done():
					return
				}
			}
		}
	}
}

// resourceLoop samples host pressure and reports exceeded limits. A sampling
// error (for example a missing tool) is skipped, not fatal.
func resourceLoop(ctx context.Context, runner CommandRunner, limits ResourceLimits, interval time.Duration, unit string, out chan<- Failure) {
	if interval <= 0 {
		interval = defaultResourceInterval
	}
	if unit == "" {
		unit = defaultResourceUnit
	}
	if runner == nil {
		runner = ExecRunner{}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case at := <-ticker.C:
			sample, err := SampleResources(ctx, runner)
			if err != nil {
				continue
			}
			for _, failure := range sample.Failures(unit, limits, at) {
				select {
				case out <- failure:
				case <-ctx.Done():
					return
				}
			}
		}
	}
}
