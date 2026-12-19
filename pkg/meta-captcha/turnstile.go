package metacaptcha

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const turnstileSiteverifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

// TurnstileProvider verifies Cloudflare Turnstile tokens server-side. The
// secret key never leaves the server, and every token is single-use: a replayed
// token is rejected even if Cloudflare would otherwise accept it again.
type TurnstileProvider struct {
	secretKey string
	hostname  string
	action    string
	timeout   time.Duration
	client    *http.Client

	// siteverifyURL is overridable in tests.
	siteverifyURL string

	mu         sync.Mutex
	usedTokens map[string]time.Time
	maxTokens  int
	now        func() time.Time
}

// NewTurnstileProvider returns a Turnstile verifier. hostname and action are
// optional restrictions; when set, the siteverify response must match them.
func NewTurnstileProvider(secretKey, hostname, action string, timeout time.Duration) *TurnstileProvider {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &TurnstileProvider{
		secretKey:     secretKey,
		hostname:      hostname,
		action:        action,
		timeout:       timeout,
		client:        &http.Client{Timeout: timeout},
		siteverifyURL: turnstileSiteverifyURL,
		usedTokens:    make(map[string]time.Time),
		maxTokens:     100000,
		now:           time.Now,
	}
}

type turnstileResponse struct {
	Success    bool     `json:"success"`
	Hostname   string   `json:"hostname"`
	Action     string   `json:"action"`
	ErrorCodes []string `json:"error-codes"`
}

// Verify calls the Turnstile siteverify endpoint. It fails closed: any network,
// timeout, or malformed response is treated as a verification failure.
func (p *TurnstileProvider) Verify(ctx context.Context, req ChallengeRequest) error {
	if strings.TrimSpace(req.Token) == "" {
		return ErrInvalidChallenge
	}
	if p.markUsed(req.Token) {
		return ErrReplayDetected
	}

	form := url.Values{}
	form.Set("secret", p.secretKey)
	form.Set("response", req.Token)
	if req.ClientIP != "" {
		form.Set("remoteip", req.ClientIP)
	}

	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.siteverifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return ErrVerificationDown
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.client.Do(httpReq)
	if err != nil {
		return ErrVerificationDown
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ErrVerificationDown
	}

	var tr turnstileResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return ErrVerificationDown
	}
	if !tr.Success {
		return ErrInvalidChallenge
	}
	if p.hostname != "" && !strings.EqualFold(tr.Hostname, p.hostname) {
		return ErrInvalidChallenge
	}
	if p.action != "" && tr.Action != p.action {
		return ErrInvalidChallenge
	}
	return nil
}

// markUsed records the token as consumed and reports whether it was already
// seen. The digest is stored instead of the raw token so the token never
// persists in memory beyond the siteverify call.
func (p *TurnstileProvider) markUsed(token string) bool {
	digest := sha256.Sum256([]byte(token))

	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for k, t := range p.usedTokens {
		if now.Sub(t) > p.timeout*2+time.Minute {
			delete(p.usedTokens, k)
		}
	}
	key := base64.RawURLEncoding.EncodeToString(digest[:])
	if _, ok := p.usedTokens[key]; ok {
		return true
	}
	if len(p.usedTokens) >= p.maxTokens {
		// Drop the oldest entries to keep memory bounded.
		var oldestKey string
		var oldest time.Time
		for k, t := range p.usedTokens {
			if oldest.IsZero() || t.Before(oldest) {
				oldest = t
				oldestKey = k
			}
		}
		if oldestKey != "" {
			delete(p.usedTokens, oldestKey)
		}
	}
	p.usedTokens[key] = now
	return false
}
