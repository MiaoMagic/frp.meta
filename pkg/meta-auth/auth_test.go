package metaauth

import (
	"strings"
	"testing"
)

func TestHashAndVerify(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("unexpected hash format: %q", hash)
	}

	ok, err := VerifyPassword("correct horse battery staple", hash)
	if err != nil {
		t.Fatalf("VerifyPassword: %v", err)
	}
	if !ok {
		t.Fatalf("expected password to verify")
	}

	ok, err = VerifyPassword("wrong", hash)
	if err != nil {
		t.Fatalf("VerifyPassword(wrong): %v", err)
	}
	if ok {
		t.Fatalf("expected wrong password to fail")
	}
}

func TestVerifyMalformedHash(t *testing.T) {
	cases := []string{
		"",
		"not-a-hash",
		"$argon2id$v=19$m=65536,t=3,p=4$bad$bad",
		"$argon2id$v=18$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdA",
	}
	for _, c := range cases {
		if _, err := VerifyPassword("x", c); err == nil {
			t.Fatalf("expected error for %q", c)
		}
	}
}

func TestHashRejectsEmptyAndOversized(t *testing.T) {
	if _, err := HashPassword(""); err == nil {
		t.Fatalf("expected error for empty password")
	}
	big := strings.Repeat("a", maxPasswordLen+1)
	if _, err := HashPassword(big); err == nil {
		t.Fatalf("expected error for oversized password")
	}
}

func TestSaltIsRandom(t *testing.T) {
	a, _ := HashPassword("password")
	b, _ := HashPassword("password")
	if a == b {
		t.Fatalf("expected unique salts to produce distinct hashes")
	}
}

func TestVerifyEmptyPasswordFails(t *testing.T) {
	hash, _ := HashPassword("secret")
	if ok, _ := VerifyPassword("", hash); ok {
		t.Fatalf("empty password must not verify")
	}
}
