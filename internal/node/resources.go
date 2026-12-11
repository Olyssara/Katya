package node

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ResourceSample is one reading of host pressure.
type ResourceSample struct {
	DiskPercent float64
	MemPercent  float64
	Load        float64
}

// ResourceLimits are thresholds; zero disables a check.
type ResourceLimits struct {
	DiskPercent float64
	MemPercent  float64
	Load        float64
}

// SampleResources reads disk, memory and load through runner (Linux tools).
func SampleResources(ctx context.Context, runner CommandRunner) (ResourceSample, error) {
	var sample ResourceSample
	disk, err := runner.Run(ctx, "df", "-P", "/")
	if err != nil {
		return sample, fmt.Errorf("node: df: %w", err)
	}
	sample.DiskPercent, err = parseDiskPercent(string(disk))
	if err != nil {
		return sample, err
	}
	mem, err := runner.Run(ctx, "cat", "/proc/meminfo")
	if err != nil {
		return sample, fmt.Errorf("node: meminfo: %w", err)
	}
	sample.MemPercent, err = parseMemPercent(string(mem))
	if err != nil {
		return sample, err
	}
	load, err := runner.Run(ctx, "cat", "/proc/loadavg")
	if err != nil {
		return sample, fmt.Errorf("node: loadavg: %w", err)
	}
	sample.Load, err = parseLoad(string(load))
	if err != nil {
		return sample, err
	}
	return sample, nil
}

// Failures returns one Failure per exceeded limit, attributed to unit.
func (s ResourceSample) Failures(unit string, limits ResourceLimits, at time.Time) []Failure {
	var failures []Failure
	add := func(kind string, value, limit float64) {
		if limit <= 0 || value < limit {
			return
		}
		failures = append(failures, Failure{
			Unit:      unit,
			Kind:      "resource",
			Signature: kind,
			Severity:  "high",
			Summary:   fmt.Sprintf("%s pressure: %.0f (limit %.0f)", kind, value, limit),
			At:        at,
		})
	}
	add("disk", s.DiskPercent, limits.DiskPercent)
	add("memory", s.MemPercent, limits.MemPercent)
	add("load", s.Load, limits.Load)
	return failures
}

func parseDiskPercent(output string) (float64, error) {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[0] == "Filesystem" {
			continue
		}
		if mount := fields[len(fields)-1]; mount != "/" {
			continue
		}
		capacity := strings.TrimSuffix(fields[len(fields)-2], "%")
		value, err := strconv.ParseFloat(capacity, 64)
		if err != nil {
			return 0, fmt.Errorf("node: parse df capacity %q: %w", capacity, err)
		}
		return value, nil
	}
	return 0, fmt.Errorf("node: df output has no root mount")
}

func parseMemPercent(meminfo string) (float64, error) {
	var total, available float64
	for _, line := range strings.Split(meminfo, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = value
		case "MemAvailable:":
			available = value
		}
	}
	if total <= 0 {
		return 0, fmt.Errorf("node: meminfo has no MemTotal")
	}
	return (total - available) / total * 100, nil
}

func parseLoad(loadavg string) (float64, error) {
	fields := strings.Fields(loadavg)
	if len(fields) == 0 {
		return 0, fmt.Errorf("node: empty loadavg")
	}
	value, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("node: parse loadavg %q: %w", fields[0], err)
	}
	return value, nil
}
