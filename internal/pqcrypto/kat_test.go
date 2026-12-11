package pqcrypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"testing"

	"github.com/c2sp/wycheproof"
)

// TestKATCompositeEd25519Half pins the Ed25519 half of Sign to RFC 8032
// test vector 1 (empty context, empty message).
func TestKATCompositeEd25519Half(t *testing.T) {
	seed, err := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	if err != nil {
		t.Fatal(err)
	}
	wantSig, err := hex.DecodeString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
	if err != nil {
		t.Fatal(err)
	}
	wantPub, err := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	if err != nil {
		t.Fatal(err)
	}

	mlSeed := make([]byte, 32)
	for i := range mlSeed {
		mlSeed[i] = byte(i + 1)
	}
	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		t.Fatalf("ML-DSA key from seed: %v", err)
	}
	id := &Identity{edPriv: ed25519.NewKeyFromSeed(seed), mlPriv: mlPriv}
	pub := id.Public()
	if !bytes.Equal(pub.Ed25519, wantPub) {
		t.Fatalf("Ed25519 public key = %x, want %x", pub.Ed25519, wantPub)
	}

	sig, err := id.Sign("", nil)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !bytes.Equal(sig[:ed25519.SignatureSize], wantSig) {
		t.Fatalf("Ed25519 signature half = %x, want %x", sig[:ed25519.SignatureSize], wantSig)
	}
	if err := Verify(pub, "", nil, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

type wycheproofFile struct {
	TestGroups []struct {
		PrivateSeed string `json:"privateSeed"`
		PublicKey   string `json:"publicKey"`
		Tests       []struct {
			TcID   int     `json:"tcId"`
			Msg    string  `json:"msg"`
			Rnd    string  `json:"rnd"`
			Sig    string  `json:"sig"`
			Ctx    *string `json:"ctx"`
			Seed   string  `json:"seed"`
			Ek     string  `json:"ek"`
			Result string  `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func loadWycheproof(t *testing.T, name string) wycheproofFile {
	t.Helper()
	data, err := fs.ReadFile(wycheproof.TestVectors, name)
	if err != nil {
		t.Fatalf("read vectors %s: %v", name, err)
	}
	var file wycheproofFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("parse vectors %s: %v", name, err)
	}
	if len(file.TestGroups) == 0 {
		t.Fatalf("no test groups in %s", name)
	}
	return file
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex: %v", err)
	}
	return b
}

func vectorContext(t *testing.T, ctx *string) string {
	t.Helper()
	if ctx == nil {
		return ""
	}
	return string(mustHex(t, *ctx))
}

// TestKATWycheproofMLDSA65Sign checks the ML-DSA half of Sign against the
// official Wycheproof/NIST seed vectors.
func TestKATWycheproofMLDSA65Sign(t *testing.T) {
	file := loadWycheproof(t, "mldsa_65_sign_seed_test.json")
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, group := range file.TestGroups {
		// A few groups provide no 32-byte seed (PKCS#8 only); skip them.
		if len(group.PrivateSeed) != 2*32 {
			continue
		}
		mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mustHex(t, group.PrivateSeed))
		if err != nil {
			t.Fatalf("ML-DSA key from seed: %v", err)
		}
		id := &Identity{edPriv: edPriv, mlPriv: mlPriv}
		for _, tv := range group.Tests {
			// No-msg vectors are mu-based; vectors with rnd are randomized.
			// Neither can be reproduced through the deterministic Sign API.
			if tv.Result != "valid" || tv.Msg == "" || tv.Rnd != "" {
				continue
			}
			ctx := vectorContext(t, tv.Ctx)
			sig, err := id.Sign(ctx, mustHex(t, tv.Msg))
			if err != nil {
				t.Fatalf("tcId %d sign: %v", tv.TcID, err)
			}
			want := mustHex(t, tv.Sig)
			if !bytes.Equal(sig[ed25519.SignatureSize:], want) {
				t.Fatalf("tcId %d ML-DSA signature mismatch", tv.TcID)
			}
			checked++
		}
	}
	t.Logf("checked %d ML-DSA-65 sign vectors", checked)
}

// TestKATWycheproofMLDSA65Verify drives Verify with official good and bad
// signature vectors. The Ed25519 half is always valid, so any rejection comes
// from the ML-DSA half.
func TestKATWycheproofMLDSA65Verify(t *testing.T) {
	file := loadWycheproof(t, "mldsa_65_verify_test.json")
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub := edPriv.Public().(ed25519.PublicKey)
	checked := 0
	for _, group := range file.TestGroups {
		// Some groups deliberately carry malformed public keys; those test
		// key parsing, not signature verification, so skip them here.
		if len(group.PublicKey) != 2*mldsa.MLDSA65().PublicKeySize() {
			continue
		}
		mlPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), mustHex(t, group.PublicKey))
		if err != nil {
			t.Fatalf("ML-DSA public key: %v", err)
		}
		pub := PublicIdentity{Ed25519: edPub, MLDSA: mlPub}
		for _, tv := range group.Tests {
			if tv.Result != "valid" && tv.Result != "invalid" {
				continue
			}
			ctx := vectorContext(t, tv.Ctx)
			msg := mustHex(t, tv.Msg)
			domain := make([]byte, 0, len(ctx)+len(msg))
			domain = append(domain, ctx...)
			domain = append(domain, msg...)
			sig := append(ed25519.Sign(edPriv, domain), mustHex(t, tv.Sig)...)
			err := Verify(pub, ctx, msg, sig)
			if tv.Result == "valid" && err != nil {
				t.Fatalf("tcId %d valid signature rejected: %v", tv.TcID, err)
			}
			if tv.Result == "invalid" && err == nil {
				t.Fatalf("tcId %d invalid signature accepted", tv.TcID)
			}
			checked++
		}
	}
	t.Logf("checked %d ML-DSA-65 verify vectors", checked)
}

// TestKATWycheproofMLKEM768Keygen checks our KEM key serialization and public
// key exposure against official ML-KEM-768 key generation vectors.
func TestKATWycheproofMLKEM768Keygen(t *testing.T) {
	file := loadWycheproof(t, "mlkem_768_keygen_seed_test.json")
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, group := range file.TestGroups {
		for _, tv := range group.Tests {
			if tv.Result != "valid" {
				continue
			}
			mlPriv, err := mlkem.NewDecapsulationKey768(mustHex(t, tv.Seed))
			if err != nil {
				t.Fatalf("tcId %d decapsulation key: %v", tv.TcID, err)
			}
			key := &KEMKey{mlPriv: mlPriv, xPriv: xPriv}
			parsed, err := ParseKEMKey(key.Bytes())
			if err != nil {
				t.Fatalf("tcId %d parse key: %v", tv.TcID, err)
			}
			want := mustHex(t, tv.Ek)
			if !bytes.Equal(parsed.Public().mlPub.Bytes(), want) {
				t.Fatalf("tcId %d encapsulation key mismatch", tv.TcID)
			}
			checked++
		}
	}
	t.Logf("checked %d ML-KEM-768 keygen vectors", checked)
}
