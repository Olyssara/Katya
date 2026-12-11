package node

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/ClayzaAubert/Katya/internal/incidents"
	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"github.com/ClayzaAubert/Katya/internal/proto"
)

const (
	defaultHeartbeat = 15 * time.Second
	maxBackoff       = 30 * time.Second
)

// Failure is one detected problem on a watched unit.
type Failure struct {
	Unit       string
	Kind       string // failed | restart_loop | log_pattern | health_fail | resource
	Signature  string // normalized, e.g. message with timestamps and numbers stripped
	Severity   string
	Summary    string
	LogExcerpt string
	At         time.Time
}

// Watcher detects failures until ctx is cancelled. A systemd watcher is not
// implemented yet; tests and future deployments supply one.
type Watcher interface {
	Watch(ctx context.Context, out chan<- Failure) error
}

// Config holds the node runtime settings.
type Config struct {
	Controller        string
	IdentityFile      string
	ControllerPinFile string
	Compat            bool
	HeartbeatInterval time.Duration
	Watcher           Watcher
	BufferDir         string
	BufferMaxEvents   int
	BufferMaxBytes    int64

	HealthChecks     []HealthCheck
	HealthInterval   time.Duration
	ResourceLimits   ResourceLimits
	ResourceInterval time.Duration
	ResourceUnit     string
	ResourceRunner   CommandRunner
}

func loadIdentity(cfg Config) (*pqcrypto.Identity, pqcrypto.PublicIdentity, error) {
	idRaw, err := os.ReadFile(cfg.IdentityFile)
	if err != nil {
		return nil, pqcrypto.PublicIdentity{}, fmt.Errorf("node: read identity: %w", err)
	}
	identity, err := pqcrypto.ParseIdentity(idRaw)
	clear(idRaw)
	if err != nil {
		return nil, pqcrypto.PublicIdentity{}, fmt.Errorf("node: parse identity: %w", err)
	}
	pinRaw, err := os.ReadFile(cfg.ControllerPinFile)
	if err != nil {
		return nil, pqcrypto.PublicIdentity{}, fmt.Errorf("node: read controller pin: %w", err)
	}
	pin, err := pqcrypto.ParsePublicIdentity(pinRaw)
	if err != nil {
		return nil, pqcrypto.PublicIdentity{}, fmt.Errorf("node: parse controller pin: %w", err)
	}
	return identity, pin, nil
}

// Run connects to the controller, reconnecting with backoff, and reports
// failures until ctx is cancelled. Incidents that cannot be sent are buffered
// when BufferDir is set and replayed on the next connection.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Controller == "" || cfg.IdentityFile == "" || cfg.ControllerPinFile == "" {
		return fmt.Errorf("node: controller, identity and controller pin are required")
	}
	identity, pin, err := loadIdentity(cfg)
	if err != nil {
		return err
	}

	failures := startFailureSources(ctx, cfg)

	var buffer *EventBuffer
	if cfg.BufferDir != "" {
		buffer, err = OpenBuffer(cfg.BufferDir, cfg.BufferMaxEvents, cfg.BufferMaxBytes)
		if err != nil {
			return err
		}
	}

	backoff := time.Second
	for ctx.Err() == nil {
		sessionErr := runSession(ctx, cfg, identity, pin, failures, buffer)
		if ctx.Err() != nil {
			return nil
		}
		if sessionErr != nil {
			slog.Warn("node session ended; reconnecting", "error", sessionErr, "backoff", backoff)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff < maxBackoff {
			backoff *= 2
		}
	}
	return nil
}

func runSession(ctx context.Context, cfg Config, identity *pqcrypto.Identity, pin pqcrypto.PublicIdentity, failures <-chan Failure, buffer *EventBuffer) error {
	opts := pqcrypto.TLSOptions{Compat: cfg.Compat}
	tlsCfg, err := pqcrypto.TLSConfig(pqcrypto.RoleNode, identity, pin, opts)
	if err != nil {
		return fmt.Errorf("node: TLS config: %w", err)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", cfg.Controller, tlsCfg)
	if err != nil {
		return fmt.Errorf("node: dial controller: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := pqcrypto.Authenticate(conn, identity, pqcrypto.RoleNode, pin, opts); err != nil {
		return fmt.Errorf("node: channel binding: %w", err)
	}

	var seq uint64
	send := func(typ string, body any) error {
		seq++
		msg, err := proto.New(newMessageID(), typ, seq, 0, body)
		if err != nil {
			return fmt.Errorf("node: build %s: %w", typ, err)
		}
		return writeMessage(conn, msg)
	}

	if err := send("hello", proto.Hello{
		NodeID:       pqcrypto.IdentityFingerprint(identity.Public()),
		Version:      "katya-node/0.1",
		Capabilities: []string{"heartbeat", "incidents"},
		Suites:       []string{pqcrypto.SuiteID},
	}); err != nil {
		return err
	}

	if buffer != nil {
		if err := buffer.Drain(ctx, func(_ context.Context, payload []byte) error {
			var incident proto.Incident
			if err := json.Unmarshal(payload, &incident); err != nil {
				return nil // drop unreadable entries
			}
			return send("incident", incident)
		}); err != nil {
			return fmt.Errorf("node: replay buffered incidents: %w", err)
		}
	}

	interval := cfg.HeartbeatInterval
	if interval <= 0 {
		interval = defaultHeartbeat
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	started := time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case failure := <-failures:
			incident := proto.Incident{
				Fingerprint: incidents.Fingerprint(failure.Unit, failure.Kind, failure.Signature),
				Unit:        failure.Unit,
				Kind:        failure.Kind,
				FirstSeen:   failure.At.Unix(),
				Count:       1,
				Severity:    failure.Severity,
				Summary:     failure.Summary,
				LogExcerpt:  policy.Redact(failure.LogExcerpt),
			}
			if err := send("incident", incident); err != nil {
				if buffer == nil {
					return err
				}
				payload, marshalErr := json.Marshal(incident)
				if marshalErr != nil {
					return err
				}
				if bufferErr := buffer.Append(payload); bufferErr != nil {
					return fmt.Errorf("node: buffer incident: %w (send error: %v)", bufferErr, err)
				}
				return nil // reconnect and replay
			}
		case <-ticker.C:
			if err := send("heartbeat", proto.Heartbeat{
				UptimeSec: int64(time.Since(started).Seconds()),
				Watched:   map[string]string{},
			}); err != nil {
				return err
			}
		}
	}
}

func newMessageID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(b)
}

func writeMessage(conn net.Conn, msg proto.Message) error {
	wire, err := msg.Marshal()
	if err != nil {
		return fmt.Errorf("node: marshal %s: %w", msg.Type, err)
	}
	if len(wire) > proto.MaxMessageSize {
		return fmt.Errorf("node: %s exceeds maximum message size", msg.Type)
	}
	if err := binary.Write(conn, binary.BigEndian, uint32(len(wire))); err != nil {
		return fmt.Errorf("node: write frame length: %w", err)
	}
	if _, err := conn.Write(wire); err != nil {
		return fmt.Errorf("node: write %s: %w", msg.Type, err)
	}
	return nil
}
