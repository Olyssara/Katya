package web

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ClayzaAubert/Katya/internal/secrets"
)

// RFC 6238 SHA-256 vectors, truncated to the 6 digits Katya displays.
func TestTOTPCodeVectors(t *testing.T) {
	secret := []byte("12345678901234567890123456789012")
	tests := []struct {
		unix int64
		want string
	}{
		{59, "119246"},
		{1111111109, "084774"},
		{1234567890, "819424"},
		{2000000000, "698825"},
	}
	for _, tt := range tests {
		got := totpCode(secret, time.Unix(tt.unix, 0))
		if got != tt.want {
			t.Fatalf("totpCode(t=%d) = %s, want %s", tt.unix, got, tt.want)
		}
	}
}

func TestVerifyTOTPWindow(t *testing.T) {
	secret := []byte("12345678901234567890123456789012")
	now := time.Unix(1234567890, 0)
	if !verifyTOTP(secret, totpCode(secret, now), now) {
		t.Fatal("current code must verify")
	}
	if !verifyTOTP(secret, totpCode(secret, now.Add(-totpStep)), now) {
		t.Fatal("previous step must verify")
	}
	if !verifyTOTP(secret, totpCode(secret, now.Add(totpStep)), now) {
		t.Fatal("next step must verify")
	}
	if verifyTOTP(secret, totpCode(secret, now.Add(2*totpStep)), now) {
		t.Fatal("two steps ahead must not verify")
	}
	if verifyTOTP(secret, "12345", now) || verifyTOTP(secret, "abcdef", now) {
		t.Fatal("malformed codes must not verify")
	}
}

func TestTOTPURI(t *testing.T) {
	secret := []byte("12345678901234567890")
	uri := totpURI(secret, "admin")
	for _, want := range []string{"otpauth://totp/", "issuer=Katya", "algorithm=SHA256", "digits=6", "period=30"} {
		if !strings.Contains(uri, want) {
			t.Fatalf("URI %q missing %q", uri, want)
		}
	}
	if !strings.Contains(uri, base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)) {
		t.Fatalf("URI %q missing the secret", uri)
	}
}

func extractBetween(t *testing.T, page, start, end string) string {
	t.Helper()
	i := strings.Index(page, start)
	if i < 0 {
		t.Fatalf("marker %q not found", start)
	}
	rest := page[i+len(start):]
	j := strings.Index(rest, end)
	if j < 0 {
		t.Fatalf("end marker %q not found", end)
	}
	return rest[:j]
}

func TestTOTPEnrollmentAndLogin(t *testing.T) {
	mk := make([]byte, 32)
	if _, err := rand.Read(mk); err != nil {
		t.Fatal(err)
	}
	defer clear(mk)
	srv, client, db := newTestServer(t, WithMasterKey(mk))
	loginAsAdmin(t, srv, client)

	resp := get(t, client, srv.URL+"/totp/setup")
	page := body(t, resp)
	secretB32 := extractBetween(t, page, `<code id="totp-secret">`, `</code>`)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretB32)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	csrf := extractCSRF(t, page)

	resp = post(t, client, srv.URL+"/totp/setup", url.Values{"csrf": {csrf}, "code": {"000000"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong setup code = %d, want 400", resp.StatusCode)
	}

	resp = post(t, client, srv.URL+"/totp/setup", url.Values{"csrf": {csrf}, "code": {totpCode(secret, time.Now())}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("setup = %d, want 303", resp.StatusCode)
	}

	var adminID int64
	var enc []byte
	if err := db.QueryRow(`SELECT id, totp_secret_enc FROM admins`).Scan(&adminID, &enc); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, secret) {
		t.Fatal("TOTP secret is stored in plaintext")
	}
	opened, err := secrets.OpenSecret(mk, totpID(adminID), totpAAD(adminID), enc)
	if err != nil {
		t.Fatalf("TOTP secret does not decrypt: %v", err)
	}
	defer clear(opened)
	if !bytes.Equal(opened, secret) {
		t.Fatal("stored TOTP secret does not match")
	}

	// Sign out and sign in again: the password alone must no longer suffice.
	csrf = sessionCSRF(t, srv, client)
	resp = post(t, client, srv.URL+"/logout", url.Values{"csrf": {csrf}})
	_ = body(t, resp)
	resp = post(t, client, srv.URL+"/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login/totp" {
		t.Fatalf("login with TOTP = %d %q, want redirect to /login/totp", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp = get(t, client, srv.URL+"/")
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login/totp" {
		t.Fatalf("pending session reached a page: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp = get(t, client, srv.URL+"/login/totp")
	challenge := body(t, resp)
	csrf = extractCSRF(t, challenge)

	resp = post(t, client, srv.URL+"/login/totp", url.Values{"csrf": {csrf}, "code": {"000000"}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong TOTP = %d, want 401", resp.StatusCode)
	}
	resp = post(t, client, srv.URL+"/login/totp", url.Values{"csrf": {csrf}, "code": {totpCode(secret, time.Now())}})
	_ = body(t, resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("TOTP challenge = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp = get(t, client, srv.URL+"/")
	_ = body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("overview after TOTP = %d, want 200", resp.StatusCode)
	}
}

func TestTOTPSetupRequiresVaultKey(t *testing.T) {
	srv, client, _ := newTestServer(t)
	loginAsAdmin(t, srv, client)
	resp := get(t, client, srv.URL+"/totp/setup")
	_ = body(t, resp)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("setup without a master key = %d, want 503", resp.StatusCode)
	}
}
