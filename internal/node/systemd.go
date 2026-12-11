package node

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const (
	defaultWatchInterval = 10 * time.Second
	journalLines         = 20
)

// CommandRunner executes a system command and returns its stdout. It is an
// interface so the watcher can be tested without systemd.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs commands on this host.
type ExecRunner struct{}

// Run implements CommandRunner with os/exec.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return nil, fmt.Errorf("node: %s: %w", name, err)
	}
	return out, nil
}

// SystemdWatcher reports failed systemd services. With Source it consumes
// D-Bus events; otherwise it polls systemctl. It is Linux-only in production.
type SystemdWatcher struct {
	Runner   CommandRunner
	Source   SystemdSource // optional D-Bus subscription
	Units    []string      // empty watches every failed service
	Interval time.Duration
	Now      func() time.Time
}

// Watch reports failures until ctx is cancelled.
func (w *SystemdWatcher) Watch(ctx context.Context, out chan<- Failure) error {
	if w.Runner == nil {
		return fmt.Errorf("node: systemd watcher has no command runner")
	}
	if w.Source != nil {
		return w.watchSource(ctx, out)
	}
	interval := w.Interval
	if interval <= 0 {
		interval = defaultWatchInterval
	}
	for {
		failures, err := w.poll(ctx)
		if err != nil {
			return err
		}
		for _, failure := range failures {
			select {
			case out <- failure:
			case <-ctx.Done():
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// watchSource turns failed-unit D-Bus events into failures.
func (w *SystemdWatcher) watchSource(ctx context.Context, out chan<- Failure) error {
	events := make(chan UnitEvent, 16)
	errCh := make(chan error, 1)
	go func() { errCh <- w.Source.Events(ctx, events) }()
	defer func() { _ = w.Source.Close() }()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errCh:
			return err
		case event := <-events:
			if event.ActiveState != "failed" {
				continue
			}
			if len(w.Units) > 0 && !containsString(w.Units, event.Unit) {
				continue
			}
			logs, err := w.Runner.Run(ctx, "journalctl",
				"-u", event.Unit, "-n", fmt.Sprint(journalLines), "--no-pager", "--output=cat")
			if err != nil {
				logs = []byte("journal unavailable")
			}
			excerpt := strings.TrimSpace(string(logs))
			now := time.Now
			if w.Now != nil {
				now = w.Now
			}
			select {
			case out <- Failure{
				Unit:       event.Unit,
				Kind:       "failed",
				Signature:  NormalizeSignature(excerpt),
				Severity:   "high",
				Summary:    "unit " + event.Unit + " failed",
				LogExcerpt: excerpt,
				At:         now(),
			}:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

func (w *SystemdWatcher) poll(ctx context.Context) ([]Failure, error) {
	out, err := w.Runner.Run(ctx, "systemctl",
		"list-units", "--type=service", "--state=failed", "--no-legend", "--plain")
	if err != nil {
		return nil, fmt.Errorf("node: list failed units: %w", err)
	}
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	var failures []Failure
	for _, unit := range parseFailedUnits(string(out)) {
		if len(w.Units) > 0 && !containsString(w.Units, unit) {
			continue
		}
		logs, err := w.Runner.Run(ctx, "journalctl",
			"-u", unit, "-n", fmt.Sprint(journalLines), "--no-pager", "--output=cat")
		if err != nil {
			logs = []byte("journal unavailable")
		}
		excerpt := strings.TrimSpace(string(logs))
		failures = append(failures, Failure{
			Unit:       unit,
			Kind:       "failed",
			Signature:  NormalizeSignature(excerpt),
			Severity:   "high",
			Summary:    "unit " + unit + " failed",
			LogExcerpt: excerpt,
			At:         now(),
		})
	}
	return failures, nil
}

// parseFailedUnits reads the unit column of `systemctl list-units` output.
func parseFailedUnits(output string) []string {
	var units []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "●"))
		line = strings.TrimSpace(strings.TrimPrefix(line, "*"))
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		unit := fields[0]
		if !strings.Contains(unit, ".") || strings.HasPrefix(unit, "UNIT") {
			continue
		}
		if !containsString(units, unit) {
			units = append(units, unit)
		}
	}
	return units
}

var (
	timestampRE = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	hexRE       = regexp.MustCompile(`\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{8,}\b`)
	numberRE    = regexp.MustCompile(`\b\d+\b`)
)

// NormalizeSignature strips timestamps, hex ids and numbers so repeated
// failures of the same kind share one fingerprint (docs/protocol.md §6).
func NormalizeSignature(logs string) string {
	s := timestampRE.ReplaceAllString(logs, "<ts>")
	s = hexRE.ReplaceAllString(s, "<hex>")
	s = numberRE.ReplaceAllString(s, "<n>")
	s = strings.Join(strings.Fields(strings.ToLower(s)), " ")
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
