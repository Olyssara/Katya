// Package secrets implements the encrypted vault specified in
// docs/post-quantum-cryptography.md §4.4.
package secrets

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/json"
	"fmt"

	"github.com/ClayzaAubert/Katya/internal/pqcrypto"
	"golang.org/x/crypto/argon2"
)

const (
	VaultVersion = 1
	saltSize     = 32
	masterKeySize = 32

	argonTime    uint32 = 3
	argonMemory  uint32 = 256 * 1024 // KiB
	argonThreads uint8  = 2

	mkAAD        = "katya/vault/mk/v1"
	recoveryAAD  = "katya/vault/recovery/v1"
	dekInfoPrefix = "katya/dek/"
)

type recoveryMaterial struct {
	KEMCiphertext []byte `json:"kem_ct"`
	WrappedMK     []byte `json:"wrapped_mk"`
}

// Vault is the serializable vault header. All key material is sealed.
type Vault struct {
	Version     int    `json:"ver"`
	Suite       string `json:"suite"`
	Salt        []byte `json:"salt"`
	MKSealed    []byte `json:"mk_sealed"`
	MKRecovery  []byte `json:"mk_recovery"`
	RecoveryPub []byte `json:"recovery_pub"`
	KeyVersion  int    `json:"key_version"`
}

// New creates a vault and returns the offline recovery private key. The caller
// must keep recoveryPriv offline and never store it with the vault.
func New(passphrase []byte) (*Vault, *pqcrypto.KEMKey, error) {
	if len(passphrase) == 0 {
		return nil, nil, fmt.Errorf("secrets: empty passphrase")
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, fmt.Errorf("secrets: salt: %w", err)
	}
	mk := make([]byte, masterKeySize)
	if _, err := rand.Read(mk); err != nil {
		clear(mk)
		return nil, nil, fmt.Errorf("secrets: master key: %w", err)
	}
	defer clear(mk)

	kek := argon2.IDKey(passphrase, salt, argonTime, argonMemory, argonThreads, masterKeySize)
	mkSealed, err := pqcrypto.Seal(kek, []byte(mkAAD), mk)
	clear(kek)
	if err != nil {
		return nil, nil, fmt.Errorf("secrets: seal master key: %w", err)
	}

	recoveryKey, err := pqcrypto.GenerateKEMKey()
	if err != nil {
		return nil, nil, fmt.Errorf("secrets: recovery key: %w", err)
	}
	ct, ss, err := pqcrypto.Encapsulate(recoveryKey.Public())
	if err != nil {
		return nil, nil, fmt.Errorf("secrets: encapsulate recovery key: %w", err)
	}
	wrapped, err := pqcrypto.Seal(ss, []byte(recoveryAAD), mk)
	clear(ss)
	if err != nil {
		return nil, nil, fmt.Errorf("secrets: wrap recovery master key: %w", err)
	}

	rm := recoveryMaterial{KEMCiphertext: ct, WrappedMK: wrapped.Marshal()}
	rmJSON, err := json.Marshal(rm)
	if err != nil {
		return nil, nil, fmt.Errorf("secrets: encode recovery material: %w", err)
	}
	v := &Vault{
		Version:     VaultVersion,
		Suite:       pqcrypto.SuiteID,
		Salt:        salt,
		MKSealed:    mkSealed.Marshal(),
		MKRecovery:  rmJSON,
		RecoveryPub: recoveryKey.Public().Bytes(),
		KeyVersion:  1,
	}
	return v, recoveryKey, nil
}

// Marshal serializes the vault header for storage.
func (v *Vault) Marshal() ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("secrets: marshal vault: %w", err)
	}
	return b, nil
}

// Parse validates and decodes a vault header.
func Parse(data []byte) (*Vault, error) {
	var v Vault
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("secrets: unmarshal vault: %w", err)
	}
	if v.Version != VaultVersion {
		return nil, fmt.Errorf("secrets: unsupported vault version %d", v.Version)
	}
	if v.Suite != pqcrypto.SuiteID {
		return nil, fmt.Errorf("secrets: unsupported suite %q", v.Suite)
	}
	if len(v.Salt) != saltSize {
		return nil, fmt.Errorf("secrets: invalid salt length %d", len(v.Salt))
	}
	return &v, nil
}

// Unlock derives the master key from the passphrase. The caller must clear the
// returned key when done.
func Unlock(data []byte, passphrase []byte) ([]byte, error) {
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if len(passphrase) == 0 {
		return nil, fmt.Errorf("secrets: empty passphrase")
	}
	e, err := pqcrypto.ParseEnvelope(v.MKSealed)
	if err != nil {
		return nil, fmt.Errorf("secrets: parse sealed master key: %w", err)
	}
	kek := argon2.IDKey(passphrase, v.Salt, argonTime, argonMemory, argonThreads, masterKeySize)
	mk, err := pqcrypto.Open(kek, []byte(mkAAD), e)
	clear(kek)
	if err != nil {
		return nil, fmt.Errorf("secrets: unlock: %w", err)
	}
	return mk, nil
}

// Recover derives the master key from the offline recovery private key. The
// caller must clear the returned key when done.
func Recover(data []byte, recoveryPriv *pqcrypto.KEMKey) ([]byte, error) {
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	var rm recoveryMaterial
	if err := json.Unmarshal(v.MKRecovery, &rm); err != nil {
		return nil, fmt.Errorf("secrets: decode recovery material: %w", err)
	}
	ss, err := recoveryPriv.Decapsulate(rm.KEMCiphertext)
	if err != nil {
		return nil, fmt.Errorf("secrets: decapsulate recovery key: %w", err)
	}
	defer clear(ss)
	e, err := pqcrypto.ParseEnvelope(rm.WrappedMK)
	if err != nil {
		return nil, fmt.Errorf("secrets: parse wrapped master key: %w", err)
	}
	mk, err := pqcrypto.Open(ss, []byte(recoveryAAD), e)
	if err != nil {
		return nil, fmt.Errorf("secrets: recover: %w", err)
	}
	return mk, nil
}

// DeriveDEK returns the per-secret data encryption key for id.
func DeriveDEK(mk []byte, id string) ([]byte, error) {
	if id == "" {
		return nil, fmt.Errorf("secrets: empty secret id")
	}
	dek, err := hkdf.Key(sha3.New256, mk, nil, dekInfoPrefix+id, masterKeySize)
	if err != nil {
		return nil, fmt.Errorf("secrets: derive DEK: %w", err)
	}
	return dek, nil
}

// SealSecret encrypts a secret under the DEK for id. aad must bind the value
// to its table, row, algorithm and version (docs/database.md).
func SealSecret(mk []byte, id string, aad, pt []byte) ([]byte, error) {
	dek, err := DeriveDEK(mk, id)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	e, err := pqcrypto.Seal(dek, aad, pt)
	if err != nil {
		return nil, fmt.Errorf("secrets: seal secret: %w", err)
	}
	return e.Marshal(), nil
}

// OpenSecret decrypts a blob produced by SealSecret.
func OpenSecret(mk []byte, id string, aad, blob []byte) ([]byte, error) {
	dek, err := DeriveDEK(mk, id)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	e, err := pqcrypto.ParseEnvelope(blob)
	if err != nil {
		return nil, fmt.Errorf("secrets: parse secret envelope: %w", err)
	}
	pt, err := pqcrypto.Open(dek, aad, e)
	if err != nil {
		return nil, fmt.Errorf("secrets: open secret: %w", err)
	}
	return pt, nil
}

// Equal compares two master keys in constant time.
func Equal(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
