package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/ClayzaAubert/Katya/internal/secrets"
)

const (
	totpDigits = 6
	totpStep   = 30 * time.Second
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// hotp is RFC 4226 with HMAC-SHA256 (RFC 6238 permits non-SHA1 HMACs; the
// repository forbids SHA-1).
func hotp(secret []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha256.New, secret)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	mod := uint32(1)
	for i := 0; i < totpDigits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", totpDigits, code%mod)
}

func totpCode(secret []byte, at time.Time) string {
	return hotp(secret, uint64(at.Unix()/int64(totpStep/time.Second)))
}

// verifyTOTP accepts the current step and one step either side.
func verifyTOTP(secret []byte, code string, at time.Time) bool {
	if len(code) != totpDigits {
		return false
	}
	ok := false
	for offset := -1; offset <= 1; offset++ {
		want := totpCode(secret, at.Add(time.Duration(offset)*totpStep))
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			ok = true
		}
	}
	return ok
}

func totpURI(secret []byte, account string) string {
	label := url.PathEscape("Katya:" + account)
	return fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=Katya&algorithm=SHA256&digits=%d&period=%d",
		label, base32NoPad.EncodeToString(secret), totpDigits, int(totpStep/time.Second))
}

func totpID(adminID int64) string   { return fmt.Sprintf("totp:%d", adminID) }
func totpAAD(adminID int64) []byte  { return []byte(fmt.Sprintf("admins|%d|0x0101|1", adminID)) }

func (s *Server) totpEnabled(r *http.Request, adminID int64) (bool, error) {
	var enc []byte
	if err := s.db.QueryRowContext(r.Context(),
		`SELECT totp_secret_enc FROM admins WHERE id = ?`, adminID).Scan(&enc); err != nil {
		return false, err
	}
	return len(enc) > 0, nil
}

// handleTOTPChallengeGet shows the second factor form for a pending login.
func (s *Server) handleTOTPChallengeGet(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.session(r)
	if sess == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !sess.PendingTOTP {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	render(r.Context(), w, http.StatusOK, totpChallengePage("", sess.CSRF))
}

// handleTOTPChallengePost verifies the second factor and completes the login.
func (s *Server) handleTOTPChallengePost(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	sess, _ := s.session(r)
	if sess == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !sess.PendingTOTP {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if len(s.mk) == 0 {
		http.Error(w, "vault key is not available", http.StatusServiceUnavailable)
		return
	}
	var enc []byte
	if err := s.db.QueryRowContext(r.Context(),
		`SELECT totp_secret_enc FROM admins WHERE id = ?`, sess.AdminID).Scan(&enc); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	secret, err := secrets.OpenSecret(s.mk, totpID(sess.AdminID), totpAAD(sess.AdminID), enc)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer clear(secret)
	if !verifyTOTP(secret, r.FormValue("code"), s.now()) {
		render(r.Context(), w, http.StatusUnauthorized, totpChallengePage("Invalid code.", sess.CSRF))
		return
	}
	s.mu.Lock()
	sess.PendingTOTP = false
	s.mu.Unlock()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// handleTOTPSetupGet starts enrollment and shows the otpauth URI.
func (s *Server) handleTOTPSetupGet(w http.ResponseWriter, r *http.Request, sess *session) {
	if len(s.mk) == 0 {
		http.Error(w, "vault key is not available", http.StatusServiceUnavailable)
		return
	}
	enabled, err := s.totpEnabled(r, sess.AdminID)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if enabled {
		render(r.Context(), w, http.StatusOK, totpSetupPage("", "", "TOTP is already enabled for this account.", sess.CSRF))
		return
	}
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	sess.totpSetup = secret
	s.mu.Unlock()
	render(r.Context(), w, http.StatusOK, totpSetupPage(
		base32NoPad.EncodeToString(secret), totpURI(secret, sess.Username), "", sess.CSRF))
}

// handleTOTPSetupPost verifies one code and stores the sealed secret.
func (s *Server) handleTOTPSetupPost(w http.ResponseWriter, r *http.Request, sess *session) {
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(sess.CSRF)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if len(s.mk) == 0 {
		http.Error(w, "vault key is not available", http.StatusServiceUnavailable)
		return
	}
	enabled, err := s.totpEnabled(r, sess.AdminID)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if enabled {
		http.Error(w, "TOTP is already enabled", http.StatusConflict)
		return
	}
	s.mu.Lock()
	secret := sess.totpSetup
	s.mu.Unlock()
	if len(secret) == 0 {
		http.Error(w, "start TOTP setup first", http.StatusBadRequest)
		return
	}
	if !verifyTOTP(secret, r.FormValue("code"), s.now()) {
		render(r.Context(), w, http.StatusBadRequest, totpSetupPage(
			base32NoPad.EncodeToString(secret), totpURI(secret, sess.Username), "Invalid code.", sess.CSRF))
		return
	}
	sealed, err := secrets.SealSecret(s.mk, totpID(sess.AdminID), totpAAD(sess.AdminID), secret)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if _, err := s.db.ExecContext(r.Context(),
		`UPDATE admins SET totp_secret_enc = ? WHERE id = ?`, sealed, sess.AdminID); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	clear(sess.totpSetup)
	sess.totpSetup = nil
	s.mu.Unlock()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
