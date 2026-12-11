package secrets

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestVaultLifecycle(t *testing.T) {
	passphrase := []byte("correct horse battery staple")
	v, recoveryPriv, err := New(passphrase)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	data, err := v.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := Parse(data); err != nil {
		t.Fatalf("parse: %v", err)
	}

	mkUnlock, err := Unlock(data, passphrase)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	defer clear(mkUnlock)
	mkRecover, err := Recover(data, recoveryPriv)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	defer clear(mkRecover)
	if !Equal(mkUnlock, mkRecover) {
		t.Fatal("passphrase unlock and offline recovery must yield the same master key")
	}

	aad := []byte("secrets|7|ssh_key|0x0101|1")
	pt := []byte("private-key-material")
	blob, err := SealSecret(mkUnlock, "ssh_key", aad, pt)
	if err != nil {
		t.Fatalf("seal secret: %v", err)
	}
	got, err := OpenSecret(mkRecover, "ssh_key", aad, blob)
	if err != nil {
		t.Fatalf("open secret: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("plaintext = %q, want %q", got, pt)
	}

	t.Run("wrong passphrase", func(t *testing.T) {
		if _, err := Unlock(data, []byte("wrong passphrase")); err == nil {
			t.Fatal("expected wrong passphrase to fail")
		}
	})
	t.Run("wrong aad", func(t *testing.T) {
		if _, err := OpenSecret(mkUnlock, "ssh_key", []byte("other|aad"), blob); err == nil {
			t.Fatal("expected AAD mismatch to fail")
		}
	})
	t.Run("wrong secret id", func(t *testing.T) {
		if _, err := OpenSecret(mkUnlock, "ssh_password", aad, blob); err == nil {
			t.Fatal("expected different DEK id to fail")
		}
	})
	t.Run("tampered secret", func(t *testing.T) {
		bad := append([]byte(nil), blob...)
		bad[len(bad)-1] ^= 0x01
		if _, err := OpenSecret(mkUnlock, "ssh_key", aad, bad); err == nil {
			t.Fatal("expected tampered secret to fail")
		}
	})
	t.Run("tampered vault", func(t *testing.T) {
		badVault := *v
		badVault.MKSealed = append([]byte(nil), v.MKSealed...)
		badVault.MKSealed[len(badVault.MKSealed)-1] ^= 0x01
		badData, err := badVault.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Unlock(badData, passphrase); err == nil {
			t.Fatal("expected tampered sealed master key to fail")
		}
	})
	t.Run("DEK domain separation", func(t *testing.T) {
		a, err := DeriveDEK(mkUnlock, "ssh_key")
		if err != nil {
			t.Fatal(err)
		}
		defer clear(a)
		b, err := DeriveDEK(mkUnlock, "ssh_password")
		if err != nil {
			t.Fatal(err)
		}
		defer clear(b)
		if Equal(a, b) {
			t.Fatal("different secret ids must derive different DEKs")
		}
		a2, err := DeriveDEK(mkUnlock, "ssh_key")
		if err != nil {
			t.Fatal(err)
		}
		defer clear(a2)
		if !Equal(a, a2) {
			t.Fatal("DEK derivation must be deterministic for the same id")
		}
	})
}

func TestVaultParseRejections(t *testing.T) {
	v, _, err := New([]byte("passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	good, err := v.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("invalid JSON", func(t *testing.T) {
		if _, err := Parse([]byte("{")); err == nil {
			t.Fatal("expected invalid JSON to fail")
		}
	})
	t.Run("wrong version", func(t *testing.T) {
		var bad map[string]any
		if err := json.Unmarshal(good, &bad); err != nil {
			t.Fatal(err)
		}
		bad["ver"] = VaultVersion + 1
		data, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data); err == nil {
			t.Fatal("expected wrong version to fail")
		}
	})
	t.Run("wrong suite", func(t *testing.T) {
		var bad map[string]any
		if err := json.Unmarshal(good, &bad); err != nil {
			t.Fatal(err)
		}
		bad["suite"] = "OTHER"
		data, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data); err == nil {
			t.Fatal("expected wrong suite to fail")
		}
	})
	t.Run("short salt", func(t *testing.T) {
		var bad map[string]any
		if err := json.Unmarshal(good, &bad); err != nil {
			t.Fatal(err)
		}
		bad["salt"] = []byte{1, 2, 3}
		data, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data); err == nil {
			t.Fatal("expected short salt to fail")
		}
	})
	t.Run("empty passphrase", func(t *testing.T) {
		if _, err := Unlock(good, nil); err == nil {
			t.Fatal("expected empty passphrase to fail")
		}
	})
}
