package pqcrypto

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
)

const maxContextLen = 255

var (
	errContextTooLong = errors.New("pqcrypto: signature context exceeds 255 bytes")
	errBadSignature   = errors.New("pqcrypto: invalid composite signature")
)

// Identity holds the two halves of a composite signing key. Signatures are
// Ed25519 || ML-DSA-65 and both halves must verify.
type Identity struct {
	edPriv ed25519.PrivateKey
	mlPriv *mldsa.PrivateKey
}

// PublicIdentity is the pinned public half of an Identity.
type PublicIdentity struct {
	Ed25519 ed25519.PublicKey
	MLDSA   *mldsa.PublicKey
}

// GenerateIdentity creates a fresh composite Ed25519 + ML-DSA-65 keypair.
func GenerateIdentity() (*Identity, error) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: generate Ed25519 key: %w", err)
	}
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: generate ML-DSA-65 key: %w", err)
	}
	return &Identity{edPriv: edPriv, mlPriv: mlPriv}, nil
}

// Public returns the public half suitable for pinning.
func (i *Identity) Public() PublicIdentity {
	return PublicIdentity{
		Ed25519: i.edPriv.Public().(ed25519.PublicKey),
		MLDSA:   i.mlPriv.PublicKey(),
	}
}

// Sign produces Ed25519(ctx||msg) || ML-DSA-65(msg, context=ctx).
func (i *Identity) Sign(ctx string, msg []byte) ([]byte, error) {
	if len(ctx) > maxContextLen {
		return nil, errContextTooLong
	}
	domain := make([]byte, 0, len(ctx)+len(msg))
	domain = append(domain, ctx...)
	domain = append(domain, msg...)

	edSig := ed25519.Sign(i.edPriv, domain)
	mlSig, err := i.mlPriv.SignDeterministic(msg, &mldsa.Options{Context: ctx})
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: ML-DSA sign: %w", err)
	}
	sig := make([]byte, 0, len(edSig)+len(mlSig))
	sig = append(sig, edSig...)
	sig = append(sig, mlSig...)
	return sig, nil
}

// Verify requires both signature halves to validate; either failure rejects.
func Verify(pub PublicIdentity, ctx string, msg, sig []byte) error {
	if len(ctx) > maxContextLen {
		return errContextTooLong
	}
	edSize := ed25519.SignatureSize
	mlSize := mldsa.MLDSA65().SignatureSize()
	if len(sig) != edSize+mlSize {
		return errBadSignature
	}

	domain := make([]byte, 0, len(ctx)+len(msg))
	domain = append(domain, ctx...)
	domain = append(domain, msg...)
	if !ed25519.Verify(pub.Ed25519, domain, sig[:edSize]) {
		return fmt.Errorf("pqcrypto: Ed25519 half failed: %w", errBadSignature)
	}
	if err := mldsa.Verify(pub.MLDSA, msg, sig[edSize:], &mldsa.Options{Context: ctx}); err != nil {
		return fmt.Errorf("pqcrypto: ML-DSA half failed: %w", err)
	}
	return nil
}

// Bytes serializes the private identity as Ed25519 seed || ML-DSA-65 seed.
// The result is secret and must be stored with mode 0400.
func (i *Identity) Bytes() []byte {
	out := make([]byte, 0, ed25519.SeedSize+32)
	out = append(out, i.edPriv.Seed()...)
	out = append(out, i.mlPriv.Bytes()...)
	return out
}

// ParseIdentity parses a serialized composite private identity.
func ParseIdentity(b []byte) (*Identity, error) {
	if len(b) != ed25519.SeedSize+32 {
		return nil, fmt.Errorf("pqcrypto: identity length %d, want %d", len(b), ed25519.SeedSize+32)
	}
	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), b[ed25519.SeedSize:])
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: parse ML-DSA seed: %w", err)
	}
	return &Identity{edPriv: ed25519.NewKeyFromSeed(b[:ed25519.SeedSize]), mlPriv: mlPriv}, nil
}

// Bytes serializes the public identity as Ed25519 key || ML-DSA-65 key.
func (p PublicIdentity) Bytes() []byte {
	out := make([]byte, 0, ed25519.PublicKeySize+mldsa.MLDSA65().PublicKeySize())
	out = append(out, p.Ed25519...)
	out = append(out, p.MLDSA.Bytes()...)
	return out
}

// ParsePublicIdentity parses the fixed-size public identity encoding.
func ParsePublicIdentity(b []byte) (PublicIdentity, error) {
	want := ed25519.PublicKeySize + mldsa.MLDSA65().PublicKeySize()
	if len(b) != want {
		return PublicIdentity{}, fmt.Errorf("pqcrypto: public identity length %d, want %d", len(b), want)
	}
	mlPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b[ed25519.PublicKeySize:])
	if err != nil {
		return PublicIdentity{}, fmt.Errorf("pqcrypto: parse ML-DSA key: %w", err)
	}
	return PublicIdentity{
		Ed25519: append([]byte(nil), b[:ed25519.PublicKeySize]...),
		MLDSA:   mlPub,
	}, nil
}
