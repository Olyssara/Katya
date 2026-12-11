package proto

import (
	"bytes"
	"testing"
	"time"
)

func TestMessageRoundTrip(t *testing.T) {
	msg, err := New("01JTEST", "heartbeat", 42, 41, Heartbeat{UptimeSec: 90, Watched: map[string]string{"nginx.service": "active"}})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(wire)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Type != "heartbeat" || parsed.Seq != 42 || parsed.Ack != 41 {
		t.Fatalf("unexpected envelope: %+v", parsed)
	}
	var hb Heartbeat
	if err := parsed.DecodeBody(&hb); err != nil {
		t.Fatal(err)
	}
	if hb.UptimeSec != 90 || hb.Watched["nginx.service"] != "active" {
		t.Fatalf("unexpected body: %+v", hb)
	}
	if err := parsed.Validate(41, time.Now()); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestMessageRejections(t *testing.T) {
	msg, err := New("01JTEST", "heartbeat", 10, 9, Heartbeat{})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("empty", func(t *testing.T) {
		if _, err := Parse(nil); err == nil {
			t.Fatal("expected empty message to fail")
		}
	})
	t.Run("oversized", func(t *testing.T) {
		if _, err := Parse(bytes.Repeat([]byte("x"), MaxMessageSize+1)); err == nil {
			t.Fatal("expected oversized message to fail")
		}
	})
	t.Run("sequence regression", func(t *testing.T) {
		if err := msg.Validate(10, time.Now()); err == nil {
			t.Fatal("expected non-increasing sequence to fail")
		}
	})
	t.Run("stale timestamp", func(t *testing.T) {
		old := msg
		old.TS = time.Now().Add(-MaxClockSkew - time.Minute).Unix()
		if err := old.Validate(9, time.Now()); err == nil {
			t.Fatal("expected stale timestamp to fail")
		}
	})
}
