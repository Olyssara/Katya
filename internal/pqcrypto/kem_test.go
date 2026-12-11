package pqcrypto

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestHybridKEMRoundTrip(t *testing.T) {
	priv, err := GenerateKEMKey()
	if err != nil {
		t.Fatalf("generate KEM key: %v", err)
	}
	pub := priv.Public()

	ct, ss, err := Encapsulate(pub)
	if err != nil {
		t.Fatalf("encapsulate: %v", err)
	}
	e, err := ParseEnvelope(ct)
	if err != nil {
		t.Fatalf("parse ciphertext: %v", err)
	}
	if e.Alg != AlgHybridMLKEM768X25519 {
		t.Fatalf("alg = %#04x", e.Alg)
	}
	got, err := priv.Decapsulate(ct)
	if err != nil {
		t.Fatalf("decapsulate: %v", err)
	}
	if !bytes.Equal(got, ss) {
		t.Fatalf("shared secret mismatch: got %x, want %x", got, ss)
	}
}

func TestHybridKEMRejectionsAndDomainSeparation(t *testing.T) {
	priv, err := GenerateKEMKey()
	if err != nil {
		t.Fatalf("generate KEM key: %v", err)
	}
	pub := priv.Public()
	ct, ss, err := Encapsulate(pub)
	if err != nil {
		t.Fatalf("encapsulate: %v", err)
	}

	t.Run("wrong private key", func(t *testing.T) {
		other, err := GenerateKEMKey()
		if err != nil {
			t.Fatal(err)
		}
		got, err := other.Decapsulate(ct)
		if err != nil {
			t.Fatalf("decapsulate: %v", err)
		}
		if bytes.Equal(got, ss) {
			t.Fatal("a different key must not derive the same shared secret")
		}
	})
	t.Run("tampered PQ ciphertext", func(t *testing.T) {
		bad := append([]byte(nil), ct...)
		bad[envelopeHeaderSize] ^= 0x01
		got, err := priv.Decapsulate(bad)
		if err != nil {
			t.Fatalf("decapsulate: %v", err)
		}
		if bytes.Equal(got, ss) {
			t.Fatal("tampered PQ ciphertext must change the shared secret")
		}
	})
	t.Run("tampered X25519 ciphertext", func(t *testing.T) {
		bad := append([]byte(nil), ct...)
		bad[len(bad)-1] ^= 0x01
		got, err := priv.Decapsulate(bad)
		if err != nil {
			t.Fatalf("decapsulate: %v", err)
		}
		if bytes.Equal(got, ss) {
			t.Fatal("tampered X25519 ciphertext must change the shared secret")
		}
	})
	t.Run("wrong algorithm", func(t *testing.T) {
		bad := append([]byte(nil), ct...)
		binary.BigEndian.PutUint16(bad[5:7], AlgAES256GCM)
		if _, err := priv.Decapsulate(bad); err == nil {
			t.Fatal("expected non-hybrid algorithm to be refused")
		}
	})
	t.Run("truncated ciphertext", func(t *testing.T) {
		if _, err := priv.Decapsulate(ct[:envelopeHeaderSize+8]); err == nil {
			t.Fatal("expected truncated ciphertext to be refused")
		}
	})
	t.Run("fresh encapsulation", func(t *testing.T) {
		ct2, ss2, err := Encapsulate(pub)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(ct, ct2) || bytes.Equal(ss, ss2) {
			t.Fatal("two encapsulations must produce fresh ciphertexts and secrets")
		}
	})
}

func TestKEMPrivateSerialization(t *testing.T) {
	priv, err := GenerateKEMKey()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseKEMKey(priv.Bytes())
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	ct, ss, err := Encapsulate(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	got, err := parsed.Decapsulate(ct)
	if err != nil {
		t.Fatalf("decapsulate with parsed key: %v", err)
	}
	if !bytes.Equal(got, ss) {
		t.Fatal("shared secret mismatch after private key round trip")
	}
	if _, err := ParseKEMKey([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected short private key to be refused")
	}
}

func TestKEMPublicSerialization(t *testing.T) {
	priv, err := GenerateKEMKey()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseKEMPublic(priv.Public().Bytes())
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	ct, ss, err := Encapsulate(parsed)
	if err != nil {
		t.Fatalf("encapsulate with parsed key: %v", err)
	}
	got, err := priv.Decapsulate(ct)
	if err != nil {
		t.Fatalf("decapsulate: %v", err)
	}
	if !bytes.Equal(got, ss) {
		t.Fatal("shared secret mismatch after public key round trip")
	}
	if _, err := ParseKEMPublic([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected short public key to be refused")
	}
}
