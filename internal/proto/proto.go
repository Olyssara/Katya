// Package proto defines controller↔node messages (katya-proto/1).
// Payloads are untrusted data: validate against a schema before use.
package proto

import (
	"encoding/json"
	"fmt"
	"time"
)

const (
	Version        = 1
	MaxMessageSize = 1 << 20
	MaxClockSkew   = 120 * time.Second
)

// Message is the wire envelope. Commands from the controller carry Sig;
// node telemetry is protected by the channel binding instead.
type Message struct {
	V    int             `json:"v"`
	ID   string          `json:"id"`
	Type string          `json:"type"`
	TS   int64           `json:"ts"`
	Seq  uint64          `json:"seq"`
	Ack  uint64          `json:"ack"`
	Body json.RawMessage `json:"body"`
	Sig  []byte          `json:"sig,omitempty"`
}

type Hello struct {
	NodeID       string   `json:"node_id"`
	Version      string   `json:"version"`
	Capabilities []string `json:"capabilities"`
	Suites       []string `json:"suites"`
}

type Heartbeat struct {
	UptimeSec int64             `json:"uptime_sec"`
	Load      float64           `json:"load"`
	Watched   map[string]string `json:"watched"`
}

// Incident is a node failure report. Every field is untrusted data and must
// be validated and redacted by the controller.
type Incident struct {
	Fingerprint string             `json:"fingerprint"`
	Unit        string             `json:"unit"`
	Kind        string             `json:"kind"`
	FirstSeen   int64              `json:"first_seen"`
	Count       int                `json:"count"`
	Severity    string             `json:"severity"`
	Summary     string             `json:"summary"`
	LogExcerpt  string             `json:"log_excerpt"`
	Metrics     map[string]float64 `json:"metrics,omitempty"`
}

// New builds a message with the current timestamp.
func New(id, typ string, seq, ack uint64, body any) (Message, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return Message{}, fmt.Errorf("proto: encode %s body: %w", typ, err)
	}
	return Message{
		V:    Version,
		ID:   id,
		Type: typ,
		TS:   time.Now().Unix(),
		Seq:  seq,
		Ack:  ack,
		Body: raw,
	}, nil
}

// Marshal encodes the envelope. Go emits struct fields in declaration order,
// which is deterministic for this fixed schema.
func (m Message) Marshal() ([]byte, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("proto: marshal: %w", err)
	}
	return b, nil
}

// Parse decodes and validates an envelope.
func Parse(b []byte) (Message, error) {
	if len(b) == 0 || len(b) > MaxMessageSize {
		return Message{}, fmt.Errorf("proto: message size %d is invalid", len(b))
	}
	var m Message
	if err := json.Unmarshal(b, &m); err != nil {
		return Message{}, fmt.Errorf("proto: decode: %w", err)
	}
	if m.V != Version {
		return Message{}, fmt.Errorf("proto: unsupported version %d", m.V)
	}
	if m.ID == "" || m.Type == "" {
		return Message{}, fmt.Errorf("proto: missing id or type")
	}
	return m, nil
}

// Validate checks monotonic sequence numbers and clock skew.
func (m Message) Validate(prevSeq uint64, now time.Time) error {
	if m.Seq <= prevSeq {
		return fmt.Errorf("proto: sequence %d did not increase past %d", m.Seq, prevSeq)
	}
	delta := now.Sub(time.Unix(m.TS, 0))
	if delta < -MaxClockSkew || delta > MaxClockSkew {
		return fmt.Errorf("proto: timestamp outside allowed skew")
	}
	return nil
}

// DecodeBody parses a message body into dst.
func (m Message) DecodeBody(dst any) error {
	if err := json.Unmarshal(m.Body, dst); err != nil {
		return fmt.Errorf("proto: decode %s body: %w", m.Type, err)
	}
	return nil
}
