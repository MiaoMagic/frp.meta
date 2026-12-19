// Package metadashboard wires the frp.meta dashboard security layer together:
// trusted-proxy resolution, a small WAF, login rate limiting, Argon2id web
// authentication, in-memory sessions, CSRF protection, human verification, and
// a bounded security-event log. It is an additive extension: when disabled it
// passes requests through untouched, preserving official FRP behavior.
package metadashboard

import (
	"fmt"
	"io/fs"
	"strings"
	"time"

	metaauth "github.com/fatedier/frp/pkg/meta-auth"
	metacaptcha "github.com/fatedier/frp/pkg/meta-captcha"
	metaratelimit "github.com/fatedier/frp/pkg/meta-ratelimit"
	metasesion "github.com/fatedier/frp/pkg/meta-session"
	metatrustedproxy "github.com/fatedier/frp/pkg/meta-trustedproxy"
	metawaf "github.com/fatedier/frp/pkg/meta-waf"
	"github.com/fatedier/frp/pkg/util/log"
)

// AuthMode selects the dashboard authentication strategy.
type AuthMode string

const (
	AuthModeDisabled AuthMode = "disabled"
	AuthModeBasic    AuthMode = "basic"
	AuthModeWeb      AuthMode = "web"
)

// ChallengeType selects the human-verification provider.
type ChallengeType string

const (
	ChallengeDisabled  ChallengeType = "disabled"
	ChallengeCaptcha   ChallengeType = "captcha"
	ChallengeTurnstile ChallengeType = "turnstile"
)

// CookieName is the session cookie name.
const CookieName = "frp_meta_session"

// Config is the parsed dashboard security configuration. Durations are concrete
// time.Duration values; callers translating from v1 config should apply
// Complete()-style defaults first.
type Config struct {
	AuthMode     AuthMode
	Username     string
	Password     string
	BasePath     string
	SecureCookie bool

	Session      SessionConfig
	Challenge    ChallengeConfig
	RateLimit    RateLimitConfig
	WAF          WAFConfig
	TrustedProxy TrustedProxyConfig
}

// SessionConfig configures session lifetime.
type SessionConfig struct {
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
	MaxSessions     int
}

// ChallengeConfig configures human verification.
type ChallengeConfig struct {
	Type      ChallengeType
	TTL       time.Duration
	Turnstile TurnstileConfig
}

// TurnstileConfig configures Cloudflare Turnstile.
type TurnstileConfig struct {
	SecretKey string
	SiteKey   string
	Hostname  string
	Action    string
	Timeout   time.Duration
}

// RateLimitConfig configures login failure tracking and challenge rate limits.
type RateLimitConfig struct {
	Thresholds           []Threshold
	Window               time.Duration
	MaxTrackedIPs        int
	MaxTrackedAccounts   int
	ChallengeWindow      time.Duration
	ChallengeMaxRequests int
	// BanDir enables persistent fail-closed ban storage. Empty disables it.
	BanDir string
	// FailClosedLockout is the ban duration applied to a fail-closed source.
	// Defaults to 15 minutes when <= 0.
	FailClosedLockout time.Duration
}

// Threshold is a single progressive-lockout step.
type Threshold struct {
	Failures int
	Lockout  time.Duration
}

// WAFConfig configures the WAF.
type WAFConfig struct {
	Mode         metawaf.Mode
	MaxBodyBytes int64
}

// TrustedProxyConfig configures trusted-proxy resolution.
type TrustedProxyConfig struct {
	Mode         metatrustedproxy.Mode
	TrustedIPs   []string
	TrustedCIDRs []string
}

// DefaultThresholds returns the recommended progressive-lockout schedule.
func DefaultThresholds() []Threshold {
	return []Threshold{
		{Failures: 5, Lockout: 15 * time.Minute},
		{Failures: 10, Lockout: 1 * time.Hour},
		{Failures: 20, Lockout: 24 * time.Hour},
	}
}

// Dashboard is the composed security layer.
type Dashboard struct {
	cfg      Config
	isWeb    bool
	basePath string

	sessions     *metasesion.Store
	passwordHash string
	challenge    metacaptcha.ChallengeProvider
	builtin      *metacaptcha.BuiltinProvider
	turnstile    *metacaptcha.TurnstileProvider
	waf          *metawaf.Engine
	loginTracker *metaratelimit.Tracker
	challengeLim *metaratelimit.FixedWindowLimiter
	banStore     *metaratelimit.BanStore
	proxy        *metatrustedproxy.Resolver
	events       *eventStore
	assets       fs.FS
}

// New builds a Dashboard. When cfg.AuthMode is not web, the returned layer is a
// transparent pass-through for authentication but still applies any configured
// WAF and trusted-proxy behavior.
func New(cfg Config, assets fs.FS) (*Dashboard, error) {
	d := &Dashboard{
		cfg:      cfg,
		isWeb:    cfg.AuthMode == AuthModeWeb,
		basePath: normalizeBasePath(cfg.BasePath),
		assets:   assets,
	}

	d.sessions = metasesion.NewStore(
		cfg.Session.IdleTimeout,
		cfg.Session.AbsoluteTimeout,
		cfg.Session.MaxSessions,
	)

	if d.isWeb {
		if strings.TrimSpace(cfg.Username) == "" {
			d.cfg.Username = "admin"
		}
		if cfg.Password == "" {
			return nil, fmt.Errorf("metadashboard: password must be set in web auth mode")
		}
		hash, err := metaauth.HashPassword(cfg.Password)
		if err != nil {
			return nil, fmt.Errorf("metadashboard: hash password: %w", err)
		}
		d.passwordHash = hash
	}

	switch cfg.Challenge.Type {
	case ChallengeCaptcha:
		ttl := cfg.Challenge.TTL
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		d.builtin = metacaptcha.NewBuiltinProvider(ttl)
		d.challenge = d.builtin
	case ChallengeTurnstile:
		t := cfg.Challenge.Turnstile
		if t.SecretKey == "" || t.SiteKey == "" {
			return nil, fmt.Errorf("metadashboard: turnstile secretKey and siteKey are required")
		}
		d.turnstile = metacaptcha.NewTurnstileProvider(t.SecretKey, t.Hostname, t.Action, t.Timeout)
		d.challenge = d.turnstile
	}

	d.waf = metawaf.New(cfg.WAF.Mode, cfg.WAF.MaxBodyBytes)

	thresholds := cfg.RateLimit.Thresholds
	if len(thresholds) == 0 {
		thresholds = DefaultThresholds()
	}
	window := cfg.RateLimit.Window
	if window <= 0 {
		window = 10 * time.Minute
	}
	maxEntries := cfg.RateLimit.MaxTrackedIPs + cfg.RateLimit.MaxTrackedAccounts
	if maxEntries <= 0 {
		maxEntries = 110000
	}
	rlThresholds := make([]metaratelimit.Threshold, 0, len(thresholds))
	for _, t := range thresholds {
		rlThresholds = append(rlThresholds, metaratelimit.Threshold{Failures: t.Failures, Lockout: t.Lockout})
	}

	// Persistent fail-closed ban storage is opt-in via BanDir. A failure to
	// open the store degrades to in-memory-only fail-closed (logged, never
	// silently pretending persistence works).
	var banStore *metaratelimit.BanStore
	if cfg.RateLimit.BanDir != "" {
		opened, openErr := metaratelimit.OpenBanStore(cfg.RateLimit.BanDir)
		if openErr != nil {
			log.Warnf("metadashboard: ban store unavailable (%v); fail-closed bans are in-memory only", openErr)
		} else {
			banStore = opened
		}
	}
	d.banStore = banStore

	d.loginTracker = metaratelimit.New(metaratelimit.Config{
		Thresholds:        rlThresholds,
		Window:            window,
		MaxEntries:        maxEntries,
		BanStore:          banStore,
		FailClosedLockout: cfg.RateLimit.FailClosedLockout,
	})

	challengeWindow := cfg.RateLimit.ChallengeWindow
	if challengeWindow <= 0 {
		challengeWindow = 10 * time.Minute
	}
	challengeMax := cfg.RateLimit.ChallengeMaxRequests
	if challengeMax <= 0 {
		challengeMax = 60
	}
	d.challengeLim = metaratelimit.NewFixedWindowLimiter(challengeMax, challengeWindow, cfg.RateLimit.MaxTrackedIPs)

	proxyMode := cfg.TrustedProxy.Mode
	if proxyMode == "" {
		proxyMode = metatrustedproxy.ModeDisabled
	}
	proxy, err := metatrustedproxy.New(proxyMode, cfg.TrustedProxy.TrustedIPs, cfg.TrustedProxy.TrustedCIDRs)
	if err != nil {
		return nil, fmt.Errorf("metadashboard: trusted proxy: %w", err)
	}
	d.proxy = proxy

	d.events = newEventStore(4096)
	return d, nil
}

// Active reports whether this layer should be installed at all. It returns true
// for web login or any explicitly enabled security feature.
func (d *Dashboard) Active() bool {
	if d == nil {
		return false
	}
	if d.isWeb {
		return true
	}
	if d.cfg.WAF.Mode != metawaf.ModeDisabled {
		return true
	}
	if d.cfg.TrustedProxy.Mode != metatrustedproxy.ModeDisabled {
		return true
	}
	if d.cfg.Challenge.Type != ChallengeDisabled {
		return true
	}
	return false
}

// IsWeb reports whether web-login authentication is active.
func (d *Dashboard) IsWeb() bool {
	return d != nil && d.isWeb
}

// Events returns a snapshot of recent security events (most recent last).
func (d *Dashboard) Events() []SecurityEvent {
	return d.events.snapshot()
}

// Close releases resources owned by the security layer, in particular the
// persistent ban store (flushing pending bans and stopping its writer).
func (d *Dashboard) Close() error {
	if d == nil || d.banStore == nil {
		return nil
	}
	return d.banStore.Close()
}

func normalizeBasePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimSuffix(p, "/")
}

func (d *Dashboard) joinPath(p string) string {
	if d.basePath == "/" {
		return p
	}
	return d.basePath + p
}

// route paths (always absolute; joined with basePath at serve time).
const (
	loginPagePath   = "/meta/login"
	loginAPIPath    = "/meta/api/login"
	challengePath   = "/meta/api/challenge"
	logoutPath      = "/meta/logout"
	assetPrefixPath = "/meta/assets/"
)
