package pqcrypto

import "fmt"

// SignDetached signs msg and returns a standalone, algorithm-tagged blob:
// magic | ver | alg | len | Ed25519||ML-DSA-65. Use it whenever a signature
// leaves the process without a surrounding protocol envelope.
func (i *Identity) SignDetached(ctx string, msg []byte) ([]byte, error) {
	raw, err := i.Sign(ctx, msg)
	if err != nil {
		return nil, err
	}
	e := Envelope{Ver: EnvelopeVersion, Alg: AlgCompositeEd25519MLDSA65, Body: raw}
	return e.Marshal(), nil
}

// VerifyDetached verifies a blob produced by SignDetached. It rejects any
// algorithm other than the composite signature suite.
func VerifyDetached(pub PublicIdentity, ctx string, msg, blob []byte) error {
	e, err := ParseEnvelope(blob)
	if err != nil {
		return fmt.Errorf("pqcrypto: parse detached signature: %w", err)
	}
	if e.Alg != AlgCompositeEd25519MLDSA65 {
		return fmt.Errorf("pqcrypto: detached signature algorithm %#04x is not a composite signature", e.Alg)
	}
	return Verify(pub, ctx, msg, e.Body)
}
