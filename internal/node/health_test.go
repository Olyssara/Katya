package node

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRunHealthChecks(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ok.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer bad.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	successArgv, failArgv := commandChecks()
	results := RunHealthChecks(context.Background(), []HealthCheck{
		{ID: "http-ok", Kind: "http", URL: ok.URL},
		{ID: "http-expect", Kind: "http", URL: ok.URL, ExpectStatus: http.StatusOK},
		{ID: "http-bad", Kind: "http", URL: bad.URL},
		{ID: "tcp-ok", Kind: "tcp", Address: listener.Addr().String()},
		{ID: "tcp-bad", Kind: "tcp", Address: "127.0.0.1:1"},
		{ID: "cmd-ok", Kind: "command", Argv: successArgv},
		{ID: "cmd-bad", Kind: "command", Argv: failArgv},
		{ID: "unknown", Kind: "carrier-pigeon"},
	})
	if len(results) != 8 {
		t.Fatalf("results = %d, want 8", len(results))
	}
	want := map[string]bool{
		"http-ok": true, "http-expect": false, "http-bad": false,
		"tcp-ok": true, "tcp-bad": false,
		"cmd-ok": true, "cmd-bad": false, "unknown": false,
	}
	for _, result := range results {
		if result.OK != want[result.CheckID] {
			t.Fatalf("%s OK = %v, want %v (detail %q)", result.CheckID, result.OK, want[result.CheckID], result.Detail)
		}
		if !result.OK && result.Detail == "" {
			t.Fatalf("%s failed without a detail", result.CheckID)
		}
	}
}

func commandChecks() (success, failure []string) {
	if runtime.GOOS == "windows" {
		return []string{"cmd.exe", "/c", "exit 0"}, []string{"cmd.exe", "/c", "exit 1"}
	}
	return []string{"sh", "-c", "exit 0"}, []string{"sh", "-c", "exit 1"}
}

func TestHealthFailureConversion(t *testing.T) {
	result := HealthResult{CheckID: "http-ok", OK: false, Detail: "status 500 at 2026-12-11T00:00:00Z"}
	failure := result.Failure("nginx.service", time.Unix(1765000000, 0))
	if failure.Unit != "nginx.service" || failure.Kind != "health_fail" || failure.Severity != "high" {
		t.Fatalf("failure = %+v", failure)
	}
	if strings.Contains(failure.Signature, "2026-12-11") || failure.Signature == "" {
		t.Fatalf("signature = %q, want normalized", failure.Signature)
	}
}
