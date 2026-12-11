package secrets

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Admin password hashing. Parameters are deliberately separate from the
// vault KDF so changing one never weakens the other.
const (
	pwTime    uint32 = 3
	pwMemory  uint32 = 64 * 1024 // KiB
	pwThreads uint8  = 2
	pwSalt            = 16
	pwKey             = 32
)

var b64 = base64.RawStdEncoding

// HashPassword returns a PHC-formatted Argon2id hash:
// $argon2id$v=19$m=...,t=...,p=...$salt$hash
func HashPassword(password []byte) (string, error) {
	salt := make([]byte, pwSalt)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("secrets: password salt: %w", err)
	}
	sum := argon2.IDKey(password, salt, pwTime, pwMemory, pwThreads, pwKey)
	defer clear(sum)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, pwMemory, pwTime, pwThreads,
		b64.EncodeToString(salt), b64.EncodeToString(sum)), nil
}

// VerifyPassword checks a password against a PHC string in constant time.
func VerifyPassword(encoded string, password []byte) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, fmt.Errorf("secrets: malformed password hash")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, fmt.Errorf("secrets: unsupported Argon2 version")
	}
	var memory, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeCost, &threads); err != nil {
		return false, fmt.Errorf("secrets: malformed Argon2 parameters")
	}
	if memory == 0 || timeCost == 0 || threads == 0 || memory > 1024*1024 {
		return false, fmt.Errorf("secrets: unsafe Argon2 parameters")
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("secrets: malformed salt")
	}
	want, err := b64.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false, fmt.Errorf("secrets: malformed hash")
	}
	got := argon2.IDKey(password, salt, timeCost, memory, threads, uint32(len(want)))
	defer clear(got)
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
