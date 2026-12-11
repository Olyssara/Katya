package node

import (
	"context"
	"fmt"
	"strings"

	"github.com/godbus/dbus/v5"
)

// UnitEvent is one systemd unit state change from D-Bus.
type UnitEvent struct {
	Unit        string
	ActiveState string
	SubState    string
	Result      string
}

// SystemdSource delivers unit events until ctx is cancelled.
type SystemdSource interface {
	Events(ctx context.Context, out chan<- UnitEvent) error
	Close() error
}

const (
	systemdDest = "org.freedesktop.systemd1"
	systemdPath = dbus.ObjectPath("/org/freedesktop/systemd1")
	unitPrefix  = "/org/freedesktop/systemd1/unit/"
)

// UnitFromPath decodes a systemd unit object path
// (/org/freedesktop/systemd1/unit/nginx_2eservice -> nginx.service).
func UnitFromPath(path dbus.ObjectPath) string {
	raw := string(path)
	if !strings.HasPrefix(raw, unitPrefix) {
		return ""
	}
	escaped := strings.TrimPrefix(raw, unitPrefix)
	var b strings.Builder
	for i := 0; i < len(escaped); i++ {
		if escaped[i] == '_' && i+2 < len(escaped) {
			var value byte
			if _, err := fmt.Sscanf(escaped[i+1:i+3], "%02x", &value); err == nil {
				b.WriteByte(value)
				i += 2
				continue
			}
		}
		b.WriteByte(escaped[i])
	}
	return b.String()
}

// ParsePropertiesChanged extracts a unit event from a PropertiesChanged signal.
func ParsePropertiesChanged(path dbus.ObjectPath, changed map[string]dbus.Variant) (UnitEvent, bool) {
	unit := UnitFromPath(path)
	if unit == "" {
		return UnitEvent{}, false
	}
	event := UnitEvent{Unit: unit}
	read := func(key string, dst *string) {
		if variant, ok := changed[key]; ok {
			if value, ok := variant.Value().(string); ok {
				*dst = value
			}
		}
	}
	read("ActiveState", &event.ActiveState)
	read("SubState", &event.SubState)
	read("Result", &event.Result)
	if event.ActiveState == "" && event.SubState == "" && event.Result == "" {
		return UnitEvent{}, false
	}
	return event, true
}

// DBusSource subscribes to systemd unit changes on the system bus.
type DBusSource struct {
	conn    *dbus.Conn
	signals chan *dbus.Signal
}

// ConnectSystemdSource opens the system bus and subscribes to unit signals.
func ConnectSystemdSource() (*DBusSource, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return nil, fmt.Errorf("node: connect to system bus: %w", err)
	}
	if err := conn.AddMatchSignal(
		dbus.WithMatchSender(systemdDest),
		dbus.WithMatchMember("PropertiesChanged"),
	); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("node: add signal match: %w", err)
	}
	manager := conn.Object(systemdDest, systemdPath)
	if call := manager.Call("org.freedesktop.systemd1.Manager.Subscribe", 0); call.Err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("node: systemd Subscribe: %w", call.Err)
	}
	signals := make(chan *dbus.Signal, 64)
	conn.Signal(signals)
	return &DBusSource{conn: conn, signals: signals}, nil
}

// Events forwards parsed unit events until ctx is cancelled.
func (s *DBusSource) Events(ctx context.Context, out chan<- UnitEvent) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case signal, ok := <-s.signals:
			if !ok {
				return fmt.Errorf("node: D-Bus signal channel closed")
			}
			if signal.Name != "org.freedesktop.DBus.Properties.PropertiesChanged" {
				continue
			}
			changed, ok := signal.Body[1].(map[string]dbus.Variant)
			if !ok {
				continue
			}
			event, ok := ParsePropertiesChanged(signal.Path, changed)
			if !ok {
				continue
			}
			select {
			case out <- event:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

// Close releases the bus connection.
func (s *DBusSource) Close() error {
	s.conn.RemoveSignal(s.signals)
	return s.conn.Close()
}
