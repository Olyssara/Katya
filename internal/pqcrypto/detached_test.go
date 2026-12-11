package pqcrypto

import (
	"encoding/binary"
	"testing"
)

func TestDetachedSignatureRoundTrip(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	pub := id.Public()
	const ctx = "katya/release/v1"
	msg := []byte("release artifact digest")

	blob, err := id.SignDetached(ctx, msg)
	if err != nil {
		t.Fatalf("sign detached: %v", err)
	}
	e, err := ParseEnvelope(blob)
	if err != nil {
		t.Fatalf("parse detached: %v", err)
	}
	if e.Alg != AlgCompositeEd25519MLDSA65 {
		t.Fatalf("alg = %#04x, want %#04x", e.Alg, AlgCompositeEd25519MLDSA65)
	}
	if e.Ver != EnvelopeVersion {
		t.Fatalf("ver = %d, want %d", e.Ver, EnvelopeVersion)
	}
	if err := VerifyDetached(pub, ctx, msg, blob); err != nil {
		t.Fatalf("verify detached: %v", err)
	}
}

func TestDetachedSignatureRejections(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	pub := id.Public()
	const ctx = "katya/approval/v1"
	msg := []byte("approval record")
	blob, err := id.SignDetached(ctx, msg)
	if err != nil {
		t.Fatalf("sign detached: %v", err)
	}

	t.Run("wrong context", func(t *testing.T) {
		if err := VerifyDetached(pub, "katya/other/v1", msg, blob); err == nil {
			t.Fatal("expected wrong context to fail")
		}
	})
	t.Run("tampered body", func(t *testing.T) {
		bad := append([]byte(nil), blob...)
		bad[len(bad)-1] ^= 0x01
		if err := VerifyDetached(pub, ctx, msg, bad); err == nil {
			t.Fatal("expected tampered signature to fail")
		}
	})
	t.Run("wrong algorithm", func(t *testing.T) {
		bad := append([]byte(nil), blob...)
		binary.BigEndian.PutUint16(bad[5:7], AlgAES256GCM)
		if err := VerifyDetached(pub, ctx, msg, bad); err == nil {
			t.Fatal("expected non-signature algorithm to be refused")
		}
	})
	t.Run("raw signature is not a detached blob", func(t *testing.T) {
		raw, err := id.Sign(ctx, msg)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyDetached(pub, ctx, msg, raw); err == nil {
			t.Fatal("expected raw signature to be refused by detached verifier")
		}
	})
}
