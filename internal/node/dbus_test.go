package node

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// TestDBusSourceLive connects to the real system bus. It only runs on a
// systemd host when KATYA_DBUS_LIVE=1 is set.
func TestDBusSourceLive(t *testing.T) {
	if os.Getenv("KATYA_DBUS_LIVE") != "1" {
		t.Skip("set KATYA_DBUS_LIVE=1 on a systemd host to connect to the real bus")
	}
	source, err := ConnectSystemdSource()
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = source.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	events := make(chan UnitEvent, 16)
	done := make(chan error, 1)
	go func() { done <- source.Events(ctx, events) }()
	if err := <-done; err != nil {
		t.Fatalf("events: %v", err)
	}
}

func TestUnitFromPath(t *testing.T) {
	tests := []struct{ path, want string }{
		{"/org/freedesktop/systemd1/unit/nginx_2eservice", "nginx.service"},
		{"/org/freedesktop/systemd1/unit/getty_40tty1_2eservice", "getty@tty1.service"},
		{"/org/freedesktop/systemd1/unit/my_2dapp_2eservice", "my-app.service"},
		{"/org/freedesktop/systemd1/unit/plain.service", "plain.service"},
		{"/org/freedesktop/systemd1", ""},
		{"/other/path", ""},
	}
	for _, tt := range tests {
		if got := UnitFromPath(dbus.ObjectPath(tt.path)); got != tt.want {
			t.Fatalf("UnitFromPath(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

func TestParsePropertiesChanged(t *testing.T) {
	path := dbus.ObjectPath("/org/freedesktop/systemd1/unit/nginx_2eservice")
	changed := map[string]dbus.Variant{
		"ActiveState": dbus.MakeVariant("failed"),
		"SubState":    dbus.MakeVariant("failed"),
		"Result":      dbus.MakeVariant("exit-code"),
	}
	event, ok := ParsePropertiesChanged(path, changed)
	if !ok || event.Unit != "nginx.service" || event.ActiveState != "failed" || event.Result != "exit-code" {
		t.Fatalf("event = %+v, ok = %v", event, ok)
	}
	if _, ok := ParsePropertiesChanged(dbus.ObjectPath("/org/freedesktop/systemd1"), changed); ok {
		t.Fatal("a non-unit path must be ignored")
	}
	if _, ok := ParsePropertiesChanged(path, map[string]dbus.Variant{"Other": dbus.MakeVariant(1)}); ok {
		t.Fatal("a property change without unit state must be ignored")
	}
}

type fakeSystemdSource struct {
	events []UnitEvent
	closed bool
}

func (f *fakeSystemdSource) Events(ctx context.Context, out chan<- UnitEvent) error {
	for _, event := range f.events {
		select {
		case out <- event:
		case <-ctx.Done():
			return nil
		}
	}
	<-ctx.Done()
	return nil
}

func (f *fakeSystemdSource) Close() error {
	f.closed = true
	return nil
}

func TestSystemdWatcherUsesSource(t *testing.T) {
	runner := &fakeCmd{outputs: map[string][]byte{
		journalKey("nginx.service"): []byte("nginx: boom\n"),
	}}
	source := &fakeSystemdSource{events: []UnitEvent{
		{Unit: "nginx.service", ActiveState: "active"},
		{Unit: "nginx.service", ActiveState: "failed"},
		{Unit: "postgres.service", ActiveState: "failed"},
	}}
	w := &SystemdWatcher{Runner: runner, Source: source, Units: []string{"nginx.service"}}
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan Failure, 4)
	done := make(chan error, 1)
	go func() { done <- w.Watch(ctx, out) }()

	select {
	case failure := <-out:
		if failure.Unit != "nginx.service" || failure.Kind != "failed" || failure.LogExcerpt != "nginx: boom" {
			t.Fatalf("failure = %+v", failure)
		}
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("no failure from the D-Bus source")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("watch: %v", err)
	}
	if !source.closed {
		t.Fatal("the source was not closed")
	}
}
