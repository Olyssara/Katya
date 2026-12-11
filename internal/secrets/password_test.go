package secrets

import (
	"strings"
	"testing"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	password := []byte("correct horse battery staple")
	encoded, err := HashPassword(password)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash format: %q", encoded)
	}

	ok, err := VerifyPassword(encoded, password)
	if err != nil || !ok {
		t.Fatalf("verify correct password = %v, %v", ok, err)
	}
	ok, err = VerifyPassword(encoded, []byte("wrong password"))
	if err != nil {
		t.Fatalf("verify wrong password: %v", err)
	}
	if ok {
		t.Fatal("wrong password accepted")
	}

	second, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if encoded == second {
		t.Fatal("hashes must use random salts")
	}
}

func TestPasswordHashRejections(t *testing.T) {
	encoded, err := HashPassword([]byte("password"))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(encoded, "$")

	tests := []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"not argon2id", strings.Replace(encoded, "argon2id", "argon2i", 1)},
		{"wrong version", strings.Replace(encoded, parts[2], "v=18", 1)},
		{"zero memory", strings.Replace(encoded, parts[3], "m=0,t=3,p=2", 1)},
		{"huge memory", strings.Replace(encoded, parts[3], "m=99999999,t=3,p=2", 1)},
		{"bad salt", strings.Join([]string{parts[0], parts[1], parts[2], parts[3], "!!!", parts[5]}, "$")},
		{"bad hash", strings.Join([]string{parts[0], parts[1], parts[2], parts[3], parts[4], "!!!"}, "$")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if ok, err := VerifyPassword(tt.input, []byte("password")); err == nil && ok {
				t.Fatal("malformed hash accepted")
			}
		})
	}
}
