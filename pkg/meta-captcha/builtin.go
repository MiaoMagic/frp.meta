package metacaptcha

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// BuiltinProvider implements a server-generated arithmetic CAPTCHA. The correct
// answer is stored only as a SHA-256 digest keyed by a high-entropy challenge
// ID, is single-use, and expires after ttl. The question returned to the client
// contains the operands but never the answer itself.
type BuiltinProvider struct {
	mu         sync.Mutex
	challenges map[string]builtinChallenge
	ttl        time.Duration
	now        func() time.Time
	maxActive  int
}

type builtinChallenge struct {
	answerHash [32]byte
	expiresAt  time.Time
}

// NewBuiltinProvider returns a built-in CAPTCHA provider with the given
// challenge lifetime (3-5 minutes recommended).
func NewBuiltinProvider(ttl time.Duration) *BuiltinProvider {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &BuiltinProvider{
		challenges: make(map[string]builtinChallenge),
		ttl:        ttl,
		now:        time.Now,
		maxActive:  10000,
	}
}

// NewChallenge issues a single-use challenge. It returns the challenge ID and a
// human-readable question. The correct answer is never returned.
func (p *BuiltinProvider) NewChallenge() (id, question string, err error) {
	left, right, err := randomOperands()
	if err != nil {
		return "", "", err
	}
	answer := left + right
	question = fmt.Sprintf("What is %d + %d?", left, right)

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return "", "", err
	}
	id = base64.RawURLEncoding.EncodeToString(idBytes)

	p.mu.Lock()
	defer p.mu.Unlock()
	p.gcLocked()

	if len(p.challenges) >= p.maxActive {
		// Refuse to grow without bound; the rate limiter in the dashboard layer
		// is the primary defense, this is a secondary hard cap.
		return "", "", ErrVerificationDown
	}
	p.challenges[id] = builtinChallenge{
		answerHash: sha256.Sum256([]byte(fmt.Sprintf("%d", answer))),
		expiresAt:  p.now().Add(p.ttl),
	}
	return id, question, nil
}

// Verify checks a challenge answer. The challenge is destroyed whether it
// succeeds or fails, enforcing single use.
func (p *BuiltinProvider) Verify(_ context.Context, req ChallengeRequest) error {
	if req.Token == "" {
		return ErrInvalidChallenge
	}

	p.mu.Lock()
	ch, ok := p.challenges[req.Token]
	if ok {
		delete(p.challenges, req.Token)
	}
	p.mu.Unlock()

	if !ok {
		return ErrInvalidChallenge
	}
	if p.now().After(ch.expiresAt) {
		return ErrChallengeExpired
	}

	got := sha256.Sum256([]byte(req.Answer))
	if subtle.ConstantTimeCompare(got[:], ch.answerHash[:]) != 1 {
		return ErrInvalidChallenge
	}
	return nil
}

// gcLocked drops expired challenges. Caller must hold p.mu.
func (p *BuiltinProvider) gcLocked() {
	now := p.now()
	for id, ch := range p.challenges {
		if now.After(ch.expiresAt) {
			delete(p.challenges, id)
		}
	}
}

func randomOperands() (int, int, error) {
	left, err := cryptoRandInt(9)
	if err != nil {
		return 0, 0, err
	}
	right, err := cryptoRandInt(9)
	if err != nil {
		return 0, 0, err
	}
	return left + 1, right + 1, nil
}

func cryptoRandInt(max int64) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(max))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}
