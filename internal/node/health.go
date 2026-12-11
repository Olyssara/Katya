package node

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"time"
)

const defaultHealthTimeout = 10 * time.Second

// HealthCheck is one configured probe. Kind is http, tcp or command.
type HealthCheck struct {
	ID           string        `json:"id"`
	Unit         string        `json:"unit"` // unit the failure is attributed to
	Kind         string        `json:"kind"`
	URL          string        `json:"url,omitempty"`
	Address      string        `json:"address,omitempty"`
	Argv         []string      `json:"argv,omitempty"`
	ExpectStatus int           `json:"expect_status,omitempty"` // http only; 0 accepts 200-399
	Timeout      time.Duration `json:"timeout,omitempty"`
}

// HealthResult is one probe outcome.
type HealthResult struct {
	CheckID string
	OK      bool
	Latency time.Duration
	Detail  string
}

// Failure converts a failed check into a node Failure.
func (r HealthResult) Failure(unit string, at time.Time) Failure {
	if unit == "" {
		unit = "host"
	}
	return Failure{
		Unit:      unit,
		Kind:      "health_fail",
		Signature: NormalizeSignature(r.CheckID + " " + r.Detail),
		Severity:  "high",
		Summary:   "health check " + r.CheckID + " failed",
		At:        at,
	}
}

// RunHealthChecks runs every check. Probes are independent, so one failure
// does not stop the rest.
func RunHealthChecks(ctx context.Context, checks []HealthCheck) []HealthResult {
	results := make([]HealthResult, 0, len(checks))
	for _, check := range checks {
		results = append(results, runHealthCheck(ctx, check))
	}
	return results
}

func runHealthCheck(ctx context.Context, check HealthCheck) HealthResult {
	timeout := check.Timeout
	if timeout <= 0 {
		timeout = defaultHealthTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	result := HealthResult{CheckID: check.ID}
	var err error
	switch check.Kind {
	case "http":
		err = checkHTTP(ctx, check)
	case "tcp":
		err = checkTCP(ctx, check)
	case "command":
		err = checkCommand(ctx, check)
	default:
		err = fmt.Errorf("unknown check kind %q", check.Kind)
	}
	result.Latency = time.Since(start)
	if err != nil {
		result.Detail = err.Error()
	} else {
		result.OK = true
	}
	return result
}

func checkHTTP(ctx context.Context, check HealthCheck) error {
	if check.URL == "" {
		return fmt.Errorf("http check needs a URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, check.URL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if check.ExpectStatus > 0 {
		if resp.StatusCode != check.ExpectStatus {
			return fmt.Errorf("status %d, want %d", resp.StatusCode, check.ExpectStatus)
		}
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 399 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func checkTCP(ctx context.Context, check HealthCheck) error {
	if check.Address == "" {
		return fmt.Errorf("tcp check needs an address")
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", check.Address)
	if err != nil {
		return err
	}
	return conn.Close()
}

func checkCommand(ctx context.Context, check HealthCheck) error {
	if len(check.Argv) == 0 {
		return fmt.Errorf("command check needs argv")
	}
	out, err := exec.CommandContext(ctx, check.Argv[0], check.Argv[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, NormalizeSignature(string(out)))
	}
	return nil
}
