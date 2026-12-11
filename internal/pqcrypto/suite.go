// Package pqcrypto is the crypto boundary for Katya: composite signatures
// and versioned envelopes. Suite definitions live only in this package.
package pqcrypto

const (
	// SuiteID is the active suite, specified in docs/post-quantum-cryptography.md.
	SuiteID = "KATYA-PQ1"

	// EnvelopeVersion is the current wire version.
	EnvelopeVersion uint8 = 1
)

// Algorithm IDs occupy two bytes on the wire so unknown blobs are rejected,
// never downgraded.
const (
	AlgCompositeEd25519MLDSA65 uint16 = 0x0001
	AlgAES256GCM               uint16 = 0x0101
	AlgHybridMLKEM768X25519    uint16 = 0x0201
)

var envelopeMagic = [4]byte{'K', 'A', 'T', 'Y'}
