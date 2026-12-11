package pqcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

// Wire format: magic | ver(1) | alg(2) | len(4) | body, where body is nonce | ct
// for AES-256-GCM. See docs/post-quantum-cryptography.md.
const envelopeHeaderSize = 4 + 1 + 2 + 4

// Envelope is a versioned, algorithm-tagged ciphertext.
type Envelope struct {
	Ver  uint8
	Alg  uint16
	Body []byte
}

// Seal encrypts pt under dek with aad and a random 96-bit nonce.
func Seal(dek, aad, pt []byte) (Envelope, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return Envelope{}, fmt.Errorf("pqcrypto: AES-256 key: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, fmt.Errorf("pqcrypto: AES-GCM: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Envelope{}, fmt.Errorf("pqcrypto: nonce: %w", err)
	}
	ct := gcm.Seal(nil, nonce, pt, aad)
	body := make([]byte, 0, len(nonce)+len(ct))
	body = append(body, nonce...)
	body = append(body, ct...)
	return Envelope{Ver: EnvelopeVersion, Alg: AlgAES256GCM, Body: body}, nil
}

// Open decrypts an envelope. Unknown algorithms and versions are rejected.
func Open(dek, aad []byte, e Envelope) ([]byte, error) {
	if e.Alg != AlgAES256GCM {
		return nil, fmt.Errorf("pqcrypto: unsupported algorithm %#04x", e.Alg)
	}
	if e.Ver != EnvelopeVersion {
		return nil, fmt.Errorf("pqcrypto: unsupported envelope version %d", e.Ver)
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: AES-256 key: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: AES-GCM: %w", err)
	}
	if len(e.Body) < gcm.NonceSize() {
		return nil, fmt.Errorf("pqcrypto: envelope body too short")
	}
	nonce := e.Body[:gcm.NonceSize()]
	ct := e.Body[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: decrypt: %w", err)
	}
	return pt, nil
}

// Marshal encodes the envelope in the canonical wire format.
func (e Envelope) Marshal() []byte {
	out := make([]byte, envelopeHeaderSize+len(e.Body))
	copy(out[:4], envelopeMagic[:])
	out[4] = e.Ver
	binary.BigEndian.PutUint16(out[5:7], e.Alg)
	binary.BigEndian.PutUint32(out[7:11], uint32(len(e.Body)))
	copy(out[envelopeHeaderSize:], e.Body)
	return out
}

// ParseEnvelope decodes and validates the canonical wire format.
func ParseEnvelope(b []byte) (Envelope, error) {
	if len(b) < envelopeHeaderSize {
		return Envelope{}, fmt.Errorf("pqcrypto: envelope too short")
	}
	if string(b[:4]) != string(envelopeMagic[:]) {
		return Envelope{}, fmt.Errorf("pqcrypto: bad envelope magic")
	}
	length := uint64(binary.BigEndian.Uint32(b[7:11]))
	if length != uint64(len(b)-envelopeHeaderSize) {
		return Envelope{}, fmt.Errorf("pqcrypto: envelope length mismatch")
	}
	return Envelope{
		Ver:  b[4],
		Alg:  binary.BigEndian.Uint16(b[5:7]),
		Body: append([]byte(nil), b[envelopeHeaderSize:]...),
	}, nil
}
