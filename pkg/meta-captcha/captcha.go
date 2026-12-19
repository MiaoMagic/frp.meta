// Package metacaptcha defines the human-verification provider interface and its
// built-in implementations: a server-generated CAPTCHA and Cloudflare
// Turnstile. Providers are stateless with respect to the login flow; they only
// verify a single challenge request.
package metacaptcha

import (
	"context"
	"errors"
)

// ChallengeRequest carries the pieces of evidence supplied by a login attempt.
type ChallengeRequest struct {
	// Token is the opaque challenge identifier issued by the provider.
	Token string
	// Answer is the user's answer (built-in CAPTCHA only). It is never logged
	// and never transmitted by the provider to the client.
	Answer string
	// ClientIP is the resolved client IP for the attempt.
	ClientIP string
	// Hostname is the hostname claimed by the client (Turnstile).
	Hostname string
	// Action is the action claimed by the client (Turnstile).
	Action string
}

// ChallengeProvider verifies a human-verification challenge.
type ChallengeProvider interface {
	Verify(ctx context.Context, req ChallengeRequest) error
}

// Common verification errors. Providers may also return context errors for
// deadlines/cancellation.
var (
	ErrInvalidChallenge = errors.New("metacaptcha: invalid challenge")
	ErrChallengeExpired = errors.New("metacaptcha: challenge expired")
	ErrReplayDetected   = errors.New("metacaptcha: challenge token already used")
	ErrVerificationDown = errors.New("metacaptcha: verification service unavailable")
)
