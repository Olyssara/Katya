package node

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func resourceRunner(disk, meminfo, loadavg string) *fakeCmd {
	return &fakeCmd{outputs: map[string][]byte{
		"df -P /":           []byte(disk),
		"cat /proc/meminfo": []byte(meminfo),
		"cat /proc/loadavg": []byte(loadavg),
	}}
}

const (
	diskOut = `Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/sda1 100000 60000 40000 60% /
/dev/sdb1 100000 10000 90000 10% /data
`
	memOut = `MemTotal:       16000000 kB
MemFree:         2000000 kB
MemAvailable:    4000000 kB
`
	loadOut = "1.50 1.20 1.10 2/345 12345\n"
)

func TestSampleResources(t *testing.T) {
	sample, err := SampleResources(context.Background(), resourceRunner(diskOut, memOut, loadOut))
	if err != nil {
		t.Fatalf("sample: %v", err)
	}
	if sample.DiskPercent != 60 {
		t.Fatalf("disk = %v, want 60 (root mount only)", sample.DiskPercent)
	}
	if sample.MemPercent != 75 {
		t.Fatalf("mem = %v, want 75", sample.MemPercent)
	}
	if sample.Load != 1.5 {
		t.Fatalf("load = %v, want 1.5", sample.Load)
	}
}

func TestSampleResourcesErrors(t *testing.T) {
	tests := []struct {
		name   string
		runner *fakeCmd
	}{
		{"df without root", resourceRunner("Filesystem 1K Used Avail Capacity Mounted\n/dev/sda 1 2 3 50% /data\n", memOut, loadOut)},
		{"meminfo without total", resourceRunner(diskOut, "MemFree: 1 kB\n", loadOut)},
		{"empty loadavg", resourceRunner(diskOut, memOut, "")},
		{"runner failure", &fakeCmd{errors: map[string]error{"df -P /": fmt.Errorf("df missing")}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := SampleResources(context.Background(), tt.runner); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestResourceFailures(t *testing.T) {
	at := time.Unix(1765000000, 0)
	sample := ResourceSample{DiskPercent: 92, MemPercent: 50, Load: 9}
	failures := sample.Failures("nginx.service", ResourceLimits{DiskPercent: 90, MemPercent: 90, Load: 8}, at)
	if len(failures) != 2 {
		t.Fatalf("failures = %+v, want disk and load", failures)
	}
	for _, failure := range failures {
		if failure.Kind != "resource" || failure.Unit != "nginx.service" || !failure.At.Equal(at) {
			t.Fatalf("failure = %+v", failure)
		}
	}
	if got := sample.Failures("u", ResourceLimits{}, at); len(got) != 0 {
		t.Fatalf("zero limits must disable checks: %+v", got)
	}
}
