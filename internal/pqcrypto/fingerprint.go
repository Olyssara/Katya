package pqcrypto

import (
	"crypto/sha3"
	"encoding/hex"
)

// IdentityFingerprint is the lowercase hex SHA3-256 of a serialized public
// identity. It identifies a controller or node in the database.
func IdentityFingerprint(p PublicIdentity) string {
	sum := sha3.Sum256(p.Bytes())
	return hex.EncodeToString(sum[:])
}
