package pqcrypto

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"fmt"
)

// xWingLabel is the 6-byte domain separator from the X-Wing draft
// (draft-connolly-cfrg-xwing-kem): "\.//^\" in hex is 5c2e2f2f5e5c.
var xWingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

// KEMKey holds the two halves of the hybrid decapsulation key.
type KEMKey struct {
	mlPriv *mlkem.DecapsulationKey768
	xPriv  *ecdh.PrivateKey
}

// KEMPublic is the pinned public half of a KEMKey.
type KEMPublic struct {
	mlPub *mlkem.EncapsulationKey768
	xPub  *ecdh.PublicKey
}

// GenerateKEMKey creates a fresh ML-KEM-768 + X25519 keypair.
func GenerateKEMKey() (*KEMKey, error) {
	mlPriv, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: generate ML-KEM-768: %w", err)
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: generate X25519: %w", err)
	}
	return &KEMKey{mlPriv: mlPriv, xPriv: xPriv}, nil
}

// Public returns the public half used by Encapsulate.
func (k *KEMKey) Public() KEMPublic {
	return KEMPublic{mlPub: k.mlPriv.EncapsulationKey(), xPub: k.xPriv.PublicKey()}
}

// Bytes serializes the public half as ML-KEM-768 key || X25519 key.
func (p KEMPublic) Bytes() []byte {
	out := make([]byte, 0, mlkem.EncapsulationKeySize768+32)
	out = append(out, p.mlPub.Bytes()...)
	out = append(out, p.xPub.Bytes()...)
	return out
}

// ParseKEMPublic parses the fixed-size hybrid public key.
func ParseKEMPublic(b []byte) (KEMPublic, error) {
	want := mlkem.EncapsulationKeySize768 + 32
	if len(b) != want {
		return KEMPublic{}, fmt.Errorf("pqcrypto: KEM public length %d, want %d", len(b), want)
	}
	mlPub, err := mlkem.NewEncapsulationKey768(b[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return KEMPublic{}, fmt.Errorf("pqcrypto: parse ML-KEM-768 key: %w", err)
	}
	xPub, err := ecdh.X25519().NewPublicKey(b[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return KEMPublic{}, fmt.Errorf("pqcrypto: parse X25519 key: %w", err)
	}
	return KEMPublic{mlPub: mlPub, xPub: xPub}, nil
}

// Bytes serializes the hybrid private key as ML-KEM seed || X25519 key.
// The result is secret and must be stored offline with mode 0400.
func (k *KEMKey) Bytes() []byte {
	out := make([]byte, 0, mlkem.SeedSize+32)
	out = append(out, k.mlPriv.Bytes()...)
	out = append(out, k.xPriv.Bytes()...)
	return out
}

// ParseKEMKey parses a serialized hybrid private key.
func ParseKEMKey(b []byte) (*KEMKey, error) {
	if len(b) != mlkem.SeedSize+32 {
		return nil, fmt.Errorf("pqcrypto: KEM private key length %d, want %d", len(b), mlkem.SeedSize+32)
	}
	mlPriv, err := mlkem.NewDecapsulationKey768(b[:mlkem.SeedSize])
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: parse ML-KEM-768 seed: %w", err)
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(b[mlkem.SeedSize:])
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: parse X25519 key: %w", err)
	}
	return &KEMKey{mlPriv: mlPriv, xPriv: xPriv}, nil
}

// Encapsulate returns an algorithm-tagged hybrid ciphertext and a 32-byte
// shared secret. The combiner mixes both shared secrets, the X25519 ephemeral
// ciphertext and the recipient's X25519 public key (X-Wing style).
func Encapsulate(pub KEMPublic) ([]byte, []byte, error) {
	ssPQ, ctPQ := pub.mlPub.Encapsulate()
	defer clear(ssPQ)

	xEph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pqcrypto: ephemeral X25519: %w", err)
	}
	ssX, err := xEph.ECDH(pub.xPub)
	if err != nil {
		return nil, nil, fmt.Errorf("pqcrypto: X25519 ECDH: %w", err)
	}
	defer clear(ssX)

	ctX := xEph.PublicKey().Bytes()
	ss := combineKEM(ssPQ, ssX, ctX, pub.xPub.Bytes())
	body := make([]byte, 0, len(ctPQ)+len(ctX))
	body = append(body, ctPQ...)
	body = append(body, ctX...)
	e := Envelope{Ver: EnvelopeVersion, Alg: AlgHybridMLKEM768X25519, Body: body}
	return e.Marshal(), ss, nil
}

// Decapsulate recovers the shared secret from a hybrid ciphertext.
func (k *KEMKey) Decapsulate(ct []byte) ([]byte, error) {
	e, err := ParseEnvelope(ct)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: parse KEM ciphertext: %w", err)
	}
	if e.Alg != AlgHybridMLKEM768X25519 {
		return nil, fmt.Errorf("pqcrypto: KEM algorithm %#04x is not hybrid ML-KEM-768 + X25519", e.Alg)
	}
	if len(e.Body) != mlkem.CiphertextSize768+32 {
		return nil, fmt.Errorf("pqcrypto: KEM ciphertext length %d is invalid", len(e.Body))
	}
	ssPQ, err := k.mlPriv.Decapsulate(e.Body[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: ML-KEM decapsulate: %w", err)
	}
	defer clear(ssPQ)

	xPub, err := ecdh.X25519().NewPublicKey(e.Body[mlkem.CiphertextSize768:])
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: parse ephemeral X25519 key: %w", err)
	}
	ssX, err := k.xPriv.ECDH(xPub)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: X25519 ECDH: %w", err)
	}
	defer clear(ssX)

	return combineKEM(ssPQ, ssX, e.Body[mlkem.CiphertextSize768:], k.xPriv.PublicKey().Bytes()), nil
}

// combineKEM is the X-Wing combiner:
// SHA3-256(ss_M || ss_X || ct_X || pk_X || label).
func combineKEM(ssPQ, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write(ssPQ)
	_, _ = h.Write(ssX)
	_, _ = h.Write(ctX)
	_, _ = h.Write(pkX)
	_, _ = h.Write(xWingLabel)
	return h.Sum(nil)
}
