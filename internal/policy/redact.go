package policy

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Redaction follows docs/policy-engine.md §5. Matches are replaced with
// [REDACTED:<kind>]. Text that cannot be processed safely is withheld
// entirely (fail closed).
var (
	privateKeyRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	authHeaderRE = regexp.MustCompile(`(?im)^(authorization\s*:\s*)(?:bearer|basic|token)?\s*[^\s]+`)
	assignmentRE = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)`)
	envLineRE    = regexp.MustCompile(`(?m)^([A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASS|PWD|KEY)[A-Z0-9_]*=)(\S.*)$`)
	jwtRE        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	awsKeyRE     = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	urlCredsRE   = regexp.MustCompile(`://[^/\s:@]+:[^/\s@]+@`)
	highEntropyRE = regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`)
)

// Redactor removes secret-shaped substrings plus known secret values.
type Redactor struct {
	known []string
}

// NewRedactor creates a redactor. knownSecrets are exact values (for example
// vault entries) that must never appear in output; values shorter than 4
// bytes are ignored to avoid destroying all text.
func NewRedactor(knownSecrets ...[]byte) *Redactor {
	r := &Redactor{}
	for _, secret := range knownSecrets {
		if len(secret) < 4 {
			continue
		}
		r.known = append(r.known, string(secret))
	}
	sort.Slice(r.known, func(i, j int) bool { return len(r.known[i]) > len(r.known[j]) })
	return r
}

// Redact removes secrets from text. The default redactor has no known values.
func Redact(text string) string {
	return NewRedactor().Redact(text)
}

// Redact removes secrets from text. On any unsafe input it withholds the
// whole text instead of risking a leak.
func (r *Redactor) Redact(text string) string {
	if !utf8.ValidString(text) {
		return "[REDACTED:invalid_utf8]"
	}
	out := privateKeyRE.ReplaceAllString(text, "[REDACTED:private_key]")
	out = authHeaderRE.ReplaceAllString(out, "${1}[REDACTED:auth_header]")
	out = assignmentRE.ReplaceAllString(out, "${1}${2}[REDACTED:secret]")
	out = envLineRE.ReplaceAllString(out, "${1}[REDACTED:env]")
	out = jwtRE.ReplaceAllString(out, "[REDACTED:jwt]")
	out = awsKeyRE.ReplaceAllString(out, "[REDACTED:aws_key]")
	out = urlCredsRE.ReplaceAllString(out, "://[REDACTED:url_credentials]@")
	out = highEntropyRE.ReplaceAllStringFunc(out, func(token string) string {
		if looksHighEntropy(token) {
			return "[REDACTED:high_entropy]"
		}
		return token
	})
	for _, known := range r.known {
		out = strings.ReplaceAll(out, known, "[REDACTED:known_secret]")
	}
	return out
}

func looksHighEntropy(s string) bool {
	var upper, lower, digit bool
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		}
	}
	return upper && lower && digit
}
