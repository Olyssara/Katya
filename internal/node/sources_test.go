package node

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestStartFailureSourcesNothingConfigured(t *testing.T) {
	if ch := startFailureSources(context.Background(), Config{}); ch != nil {
		t.Fatal("no sources must mean no channel")
	}
}

func TestHealthLoopEmitsFailure(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer bad.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan Failure, 4)
	go healthLoop(ctx, []HealthCheck{
		{ID: "probe", Unit: "nginx.service", Kind: "http", URL: bad.URL},
	}, 5*time.Millisecond, out)
	select {
	case failure := <-out:
		if failure.Unit != "nginx.service" || failure.Kind != "health_fail" || failure.Signature == "" {
			t.Fatalf("failure = %+v", failure)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("health loop reported nothing")
	}
}

func TestResourceLoopEmitsFailure(t *testing.T) {
	disk95 := strings.Replace(diskOut, "60%", "95%", 1)
	runner := resourceRunner(disk95, memOut, loadOut)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan Failure, 4)
	go resourceLoop(ctx, runner, ResourceLimits{DiskPercent: 90}, 5*time.Millisecond, "nginx.service", out)
	select {
	case failure := <-out:
		if failure.Kind != "resource" || failure.Unit != "nginx.service" || failure.Signature != "disk" {
			t.Fatalf("failure = %+v", failure)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("resource loop reported nothing")
	}
}

func TestResourceLoopSurvivesSamplingError(t *testing.T) {
	runner := &fakeCmd{errors: map[string]error{"df -P /": fmt.Errorf("df missing")}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	out := make(chan Failure, 1)
	resourceLoop(ctx, runner, ResourceLimits{DiskPercent: 90}, 5*time.Millisecond, "", out)
	select {
	case failure := <-out:
		t.Fatalf("a sampling error must not emit a failure: %+v", failure)
	default:
	}
}
