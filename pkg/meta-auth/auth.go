// Package metaauth provides Argon2id password hashing and verification for the
// frp.meta web login. It stores a self-describing PHC-style encoded hash string
// and never returns or logs plaintext passwords.
//
// The package makes a best effort to clear temporary password bytes, but it
// must not be assumed that Go's garbage collector or this package can guarantee
// absolute in-memory erasure of secrets.
package metaauth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params describes the Argon2id cost parameters.
type Params struct {
	// Time is the number of iterations.
	Time uint32
	// Memory is the memory cost in KiB.
	Memory uint32
	// Threads is the degree of parallelism.
	Threads uint8
	// KeyLen is the output key length in bytes.
	KeyLen uint32
	// SaltLen is the salt length in bytes.
	SaltLen uint32
}

// DefaultParams returns conservative interactive Argon2id parameters. They are
// the RFC 9106 "moderate" memory profile with a reduced iteration count suited
// to an interactive login endpoint. Deployments should re-benchmark for their
// hardware; the encoded hash records the parameters so verification follows
// whatever was used at hash time.
func DefaultParams() Params {
	return Params{
		Time:    3,
		Memory:  64 * 1024,
		Threads: 4,
		KeyLen:  32,
		SaltLen: 16,
	}
}

var (
	ErrInvalidHash       = errors.New("metaauth: invalid password hash")
	ErrPasswordTooLong   = errors.New("metaauth: password exceeds maximum length")
	ErrPasswordMismatch  = errors.New("metaauth: password mismatch")
	ErrUnsupportedParams = errors.New("metaauth: unsupported hash parameters")
)

// maxPasswordLen bounds the accepted plaintext length so an attacker cannot
// drive unbounded Argon2 memory allocation through the login endpoint. The
// actual hashing is length-agnostic once a password passes this gate.
const maxPasswordLen = 1024

// HashPassword hashes password with DefaultParams and returns the encoded hash.
func HashPassword(password string) (string, error) {
	return HashPasswordWithParams(password, DefaultParams())
}

// HashPasswordWithParams hashes password with the given parameters.
func HashPasswordWithParams(password string, p Params) (string, error) {
	if len(password) == 0 || len(password) > maxPasswordLen {
		return "", ErrPasswordTooLong
	}
	salt, err := randomBytes(int(p.SaltLen))
	if err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	return encode(p, salt, key), nil
}

// VerifyPassword reports whether password matches the encoded Argon2id hash. It
// uses a constant-time comparison and validates embedded parameters before
// hashing so a malformed or hostile hash cannot drive excessive work.
func VerifyPassword(password, encoded string) (bool, error) {
	if len(password) == 0 || len(password) > maxPasswordLen {
		return false, nil
	}
	p, salt, key, err := decode(encoded)
	if err != nil {
		return false, err
	}
	if err := validateParams(p); err != nil {
		return false, err
	}

	// Best-effort zeroing of the temporary plaintext copy.
	pw := []byte(password)
	defer func() {
		for i := range pw {
			pw[i] = 0
		}
		// Prevent the compiler from eliding the zeroing before the final use.
		runtime.KeepAlive(pw)
	}()

	candidate := argon2.IDKey(pw, salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	if subtle.ConstantTimeCompare(candidate, key) != 1 {
		return false, nil
	}
	return true, nil
}

// randomBytes returns n cryptographically random bytes.
func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// encode produces the PHC-style encoded hash:
//
//	$argon2id$v=19$m=65536,t=3,p=4$<salt-b64>$<key-b64>
func encode(p Params, salt, key []byte) string {
	b64 := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads, b64(salt), b64(key),
	)
}

// decode parses the encoded form produced by encode.
func decode(encoded string) (Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	// Splitting "$argon2id$..." yields ["", "argon2id", "v=19", "m=...,t=...,p=...", salt, key].
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return Params{}, nil, nil, ErrInvalidHash
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return Params{}, nil, nil, ErrInvalidHash
	}

	var p Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil {
		return Params{}, nil, nil, ErrInvalidHash
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return Params{}, nil, nil, ErrInvalidHash
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return Params{}, nil, nil, ErrInvalidHash
	}
	if len(salt) < 8 || len(key) < 16 {
		return Params{}, nil, nil, ErrInvalidHash
	}
	p.SaltLen = uint32(len(salt))
	p.KeyLen = uint32(len(key))
	return p, salt, key, nil
}

// validateParams rejects parameters that are clearly unreasonable for an
// interactive endpoint, protecting against denial of service via a crafted
// stored hash.
func validateParams(p Params) error {
	if p.Time == 0 || p.Time > 20 {
		return ErrUnsupportedParams
	}
	if p.Memory < 8*1024 || p.Memory > 1024*1024 {
		return ErrUnsupportedParams
	}
	if p.Threads == 0 || p.Threads > 64 {
		return ErrUnsupportedParams
	}
	if p.KeyLen < 16 || p.KeyLen > 1024 {
		return ErrUnsupportedParams
	}
	if p.SaltLen < 8 || p.SaltLen > 1024 {
		return ErrUnsupportedParams
	}
	return nil
}
