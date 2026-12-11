package pqcrypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"testing"
)

func testDEK(t *testing.T) []byte {
	t.Helper()
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		t.Fatalf("random DEK: %v", err)
	}
	return dek
}

func mustReject(t *testing.T, pub PublicIdentity, ctx string, msg, sig []byte) {
	t.Helper()
	if err := Verify(pub, ctx, msg, sig); err == nil {
		t.Fatal("expected signature verification to fail")
	}
}

func TestCompositeSignatureRoundTrip(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	pub := id.Public()
	const ctx = "katya/plan/v1"
	msg := []byte("incident: nginx.service failed")

	sig, err := id.Sign(ctx, msg)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := Verify(pub, ctx, msg, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}

	parsed, err := ParsePublicIdentity(pub.Bytes())
	if err != nil {
		t.Fatalf("parse public identity: %v", err)
	}
	if err := Verify(parsed, ctx, msg, sig); err != nil {
		t.Fatalf("verify with parsed identity: %v", err)
	}
}

func TestIdentitySerialization(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseIdentity(id.Bytes())
	if err != nil {
		t.Fatalf("parse identity: %v", err)
	}
	const ctx = "katya/test/v1"
	msg := []byte("message")
	sig, err := parsed.Sign(ctx, msg)
	if err != nil {
		t.Fatalf("sign with parsed identity: %v", err)
	}
	if err := Verify(id.Public(), ctx, msg, sig); err != nil {
		t.Fatalf("verify with original public key: %v", err)
	}
	if _, err := ParseIdentity([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected short identity to be refused")
	}
}

func TestCompositeSignatureRejections(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	pub := id.Public()
	const ctx = "katya/node-msg/v1"
	msg := []byte("payload")
	sig, err := id.Sign(ctx, msg)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	t.Run("wrong context", func(t *testing.T) {
		mustReject(t, pub, "katya/other/v1", msg, sig)
	})
	t.Run("tampered message", func(t *testing.T) {
		mustReject(t, pub, ctx, []byte("payload!"), sig)
	})
	t.Run("tampered Ed25519 half", func(t *testing.T) {
		bad := append([]byte(nil), sig...)
		bad[0] ^= 0x01
		mustReject(t, pub, ctx, msg, bad)
	})
	t.Run("tampered ML-DSA half", func(t *testing.T) {
		bad := append([]byte(nil), sig...)
		bad[len(bad)-1] ^= 0x01
		mustReject(t, pub, ctx, msg, bad)
	})
	t.Run("truncated signature", func(t *testing.T) {
		mustReject(t, pub, ctx, msg, sig[:len(sig)-1])
	})
	t.Run("context too long", func(t *testing.T) {
		long := strings.Repeat("x", maxContextLen+1)
		if _, err := id.Sign(long, msg); err == nil {
			t.Fatal("expected oversized context to be refused")
		}
	})
	t.Run("wrong public key", func(t *testing.T) {
		other, err := GenerateIdentity()
		if err != nil {
			t.Fatalf("generate other identity: %v", err)
		}
		mustReject(t, other.Public(), ctx, msg, sig)
	})
}

func TestEnvelopeRoundTripAndWireFormat(t *testing.T) {
	dek := testDEK(t)
	aad := []byte("secrets|id|7|0x0101|1")
	pt := []byte("vault master key material")

	e, err := Seal(dek, aad, pt)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	wire := e.Marshal()
	if got := string(wire[:4]); got != string(envelopeMagic[:]) {
		t.Fatalf("magic = %q", got)
	}
	if wire[4] != EnvelopeVersion {
		t.Fatalf("version = %d, want %d", wire[4], EnvelopeVersion)
	}
	if got := binary.BigEndian.Uint16(wire[5:7]); got != AlgAES256GCM {
		t.Fatalf("alg = %#04x, want %#04x", got, AlgAES256GCM)
	}
	if got := binary.BigEndian.Uint32(wire[7:11]); got != uint32(len(e.Body)) {
		t.Fatalf("length = %d, want %d", got, len(e.Body))
	}

	parsed, err := ParseEnvelope(wire)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got, err := Open(dek, aad, parsed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("plaintext = %q, want %q", got, pt)
	}
}

func TestEnvelopeRejections(t *testing.T) {
	dek := testDEK(t)
	aad := []byte("settings|telegram.token|1|0x0101|1")
	e, err := Seal(dek, aad, []byte("secret"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	wire := e.Marshal()

	t.Run("wrong aad", func(t *testing.T) {
		if _, err := Open(dek, []byte("other"), e); err == nil {
			t.Fatal("expected AAD mismatch to fail")
		}
	})
	t.Run("tampered ciphertext", func(t *testing.T) {
		bad := append([]byte(nil), e.Body...)
		bad[len(bad)-1] ^= 0x01
		badEnv := e
		badEnv.Body = bad
		if _, err := Open(dek, aad, badEnv); err == nil {
			t.Fatal("expected tampered ciphertext to fail")
		}
	})
	t.Run("unknown algorithm", func(t *testing.T) {
		bad := e
		bad.Alg = 0xffff
		if _, err := Open(dek, aad, bad); err == nil {
			t.Fatal("expected unknown algorithm to be refused")
		}
	})
	t.Run("unsupported version", func(t *testing.T) {
		bad := e
		bad.Ver = EnvelopeVersion + 1
		if _, err := Open(dek, aad, bad); err == nil {
			t.Fatal("expected unsupported version to be refused")
		}
	})
	t.Run("short body", func(t *testing.T) {
		bad := e
		bad.Body = []byte{1, 2}
		if _, err := Open(dek, aad, bad); err == nil {
			t.Fatal("expected short body to be refused")
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		if _, err := Open(testDEK(t), aad, e); err == nil {
			t.Fatal("expected wrong key to fail")
		}
	})
	t.Run("bad magic", func(t *testing.T) {
		bad := append([]byte(nil), wire...)
		bad[0] = 'X'
		if _, err := ParseEnvelope(bad); err == nil {
			t.Fatal("expected bad magic to be refused")
		}
	})
	t.Run("truncated wire", func(t *testing.T) {
		if _, err := ParseEnvelope(wire[:envelopeHeaderSize+2]); err == nil {
			t.Fatal("expected truncated envelope to be refused")
		}
	})
	t.Run("length mismatch", func(t *testing.T) {
		bad := append([]byte(nil), wire...)
		binary.BigEndian.PutUint32(bad[7:11], 0xffffffff)
		if _, err := ParseEnvelope(bad); err == nil {
			t.Fatal("expected length mismatch to be refused")
		}
	})
}

func TestEnvelopeNoncesAreRandom(t *testing.T) {
	dek := testDEK(t)
	aad := []byte("aad")
	pt := []byte("same plaintext")
	first, err := Seal(dek, aad, pt)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Seal(dek, aad, pt)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.Body, second.Body) {
		t.Fatal("two seals of the same plaintext must use different nonces")
	}
}
