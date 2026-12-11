package policy

import (
	"strings"
	"testing"
)

const testPrivateKey = `-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDd6b3JnZSBzZWNyZXQga2V5IG1hdGVyaWFs
-----END OPENSSH PRIVATE KEY-----`

func TestRedactRemovesSecrets(t *testing.T) {
	tests := []struct {
		name     string
		in       string
		leak     string // must not appear in the output
		contains string // optional marker expectation
	}{
		{"private key block", "before\n" + testPrivateKey + "\nafter", "b3BlbnNzaC1rZXkt", "[REDACTED:private_key]"},
		{"password assignment", `login failed: password=hunter2 retry`, "hunter2", "[REDACTED:secret]"},
		{"token assignment", `token: "abc123xyz"`, "abc123xyz", "[REDACTED:secret]"},
		{"api key assignment", `api_key = sk-live-123456`, "sk-live-123456", "[REDACTED:secret]"},
		{"authorization header", "Authorization: Bearer eyJhbGciOi.payload.sig", "eyJhbGciOi.payload.sig", "[REDACTED:auth_header]"},
		{"aws key", "key AKIAIOSFODNN7EXAMPLE found", "AKIAIOSFODNN7EXAMPLE", "[REDACTED:aws_key]"},
		{"jwt", "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "eyJhbGciOiJIUzI1NiJ9", "[REDACTED:jwt]"},
		{"url credentials", "postgres://admin:s3cret@db.example.invalid:5432/katya", "s3cret", "[REDACTED:url_credentials]"},
		{"env line", "DB_PASSWORD=supersecretvalue", "supersecretvalue", "[REDACTED:env]"},
		{"high entropy", "nonce 9fK2mQ7xLp4Vz8Rt1Yw6Ns3Bd5Hj0GaC2Ee4Uu7Ii9Oo", "9fK2mQ7xLp4Vz8Rt1Yw6Ns3Bd5Hj0GaC2Ee4Uu7Ii9Oo", "[REDACTED:high_entropy]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Redact(tt.in)
			if strings.Contains(got, tt.leak) {
				t.Fatalf("secret leaked: %q", got)
			}
			if tt.contains != "" && !strings.Contains(got, tt.contains) {
				t.Fatalf("marker %q missing from %q", tt.contains, got)
			}
		})
	}
}

func TestRedactKnownSecrets(t *testing.T) {
	known := []byte("vault-secret-value")
	r := NewRedactor(known)
	out := r.Redact("connecting with vault-secret-value now")
	if strings.Contains(out, string(known)) {
		t.Fatalf("known secret leaked: %q", out)
	}
	if !strings.Contains(out, "[REDACTED:known_secret]") {
		t.Fatalf("marker missing: %q", out)
	}
	// Overlapping known secrets: the longest wins and nothing leaks.
	r = NewRedactor([]byte("abcd"), []byte("abcdef"))
	out = r.Redact("x abcdef y")
	if strings.Contains(out, "abcdef") || strings.Contains(out, "abcd") {
		t.Fatalf("overlapping secret leaked: %q", out)
	}
	// Too-short values are ignored rather than redacting everything.
	if got := NewRedactor([]byte("ab")).Redact("abc"); got != "abc" {
		t.Fatalf("short known secret changed text: %q", got)
	}
}

func TestRedactPreservesOrdinaryText(t *testing.T) {
	inputs := []string{
		"nginx.service failed with exit code 1 at 02:14",
		"hash 9f3a1c7e8b2d4f6a0c1e3b5d7f9a2c4e6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f6a",
		"GET /healthz 200 in 3ms",
		"",
	}
	for _, in := range inputs {
		if got := Redact(in); got != in {
			t.Fatalf("Redact(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestRedactFailsClosedOnInvalidUTF8(t *testing.T) {
	got := Redact("ok \xff\xfe secret")
	if got != "[REDACTED:invalid_utf8]" {
		t.Fatalf("invalid UTF-8 = %q, want withheld", got)
	}
}
