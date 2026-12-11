package node

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

type fakeCmd struct {
	outputs map[string][]byte
	errors  map[string]error
	calls   []string
}

func (f *fakeCmd) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, key)
	if err, ok := f.errors[key]; ok {
		return nil, err
	}
	return f.outputs[key], nil
}

const listKey = "systemctl list-units --type=service --state=failed --no-legend --plain"

func journalKey(unit string) string {
	return "journalctl -u " + unit + " -n 20 --no-pager --output=cat"
}

func TestParseFailedUnits(t *testing.T) {
	output := `● nginx.service loaded failed failed A high performance web server
  postgres.service loaded failed failed PostgreSQL database server
● sshd.service  loaded active running OpenSSH server
UNIT LOAD ACTIVE SUB DESCRIPTION
`
	got := parseFailedUnits(output)
	want := []string{"nginx.service", "postgres.service", "sshd.service"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("parseFailedUnits = %v, want %v", got, want)
	}
}

func TestNormalizeSignature(t *testing.T) {
	a := "2026-12-11T10:00:01Z nginx[1234]: worker 8 exited with 0xdeadbeef after 5 retries"
	b := "2026-12-12T23:59:59Z nginx[9999]: worker 2 exited with 0xcafebabe after 42 retries"
	if NormalizeSignature(a) != NormalizeSignature(b) {
		t.Fatalf("signatures differ:\n%q\n%q", NormalizeSignature(a), NormalizeSignature(b))
	}
	c := "nginx: invalid directive in /etc/nginx/nginx.conf"
	if NormalizeSignature(a) == NormalizeSignature(c) {
		t.Fatal("different messages must have different signatures")
	}
	long := NormalizeSignature(strings.Repeat("word ", 200))
	if len(long) > 256 {
		t.Fatalf("signature is %d chars, want <= 256", len(long))
	}
}

func TestSystemdWatcherPoll(t *testing.T) {
	runner := &fakeCmd{
		outputs: map[string][]byte{
			listKey: []byte("● nginx.service loaded failed failed nginx\n● postgres.service loaded failed failed postgres\n"),
			journalKey("nginx.service"): []byte("nginx: [emerg] invalid directive\n"),
		},
	}
	w := &SystemdWatcher{Runner: runner, Units: []string{"nginx.service"}}
	failures, err := w.poll(context.Background())
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if len(failures) != 1 {
		t.Fatalf("failures = %+v, want only the watched unit", failures)
	}
	f := failures[0]
	if f.Unit != "nginx.service" || f.Kind != "failed" || f.Severity != "high" {
		t.Fatalf("failure = %+v", f)
	}
	if !strings.Contains(f.LogExcerpt, "invalid directive") || f.Signature == "" {
		t.Fatalf("failure = %+v", f)
	}
	for _, call := range runner.calls {
		if strings.Contains(call, "postgres") {
			t.Fatalf("queried an unwatched unit: %s", call)
		}
	}
}

func TestSystemdWatcherErrors(t *testing.T) {
	runner := &fakeCmd{errors: map[string]error{listKey: fmt.Errorf("systemctl not found")}}
	w := &SystemdWatcher{Runner: runner}
	if _, err := w.poll(context.Background()); err == nil {
		t.Fatal("expected the runner error to propagate")
	}
	if err := (&SystemdWatcher{}).Watch(context.Background(), make(chan Failure)); err == nil {
		t.Fatal("expected a nil runner to be rejected")
	}
}

func TestSystemdWatcherWatchLoop(t *testing.T) {
	runner := &fakeCmd{outputs: map[string][]byte{
		listKey:                     []byte("nginx.service loaded failed failed nginx\n"),
		journalKey("nginx.service"): []byte("boom 42\n"),
	}}
	w := &SystemdWatcher{Runner: runner, Interval: 5 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan Failure, 4)
	done := make(chan error, 1)
	go func() { done <- w.Watch(ctx, out) }()

	select {
	case f := <-out:
		if f.Unit != "nginx.service" {
			t.Fatalf("failure = %+v", f)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watcher did not report a failure")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("watch: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not stop after cancellation")
	}
}
