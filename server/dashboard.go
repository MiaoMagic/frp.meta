package server

import (
	"time"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	metadashboard "github.com/fatedier/frp/pkg/meta-dashboard"
	metatrustedproxy "github.com/fatedier/frp/pkg/meta-trustedproxy"
	metawaf "github.com/fatedier/frp/pkg/meta-waf"
	"github.com/fatedier/frp/web/meta-frps"
)

// newDashboardLayer translates the v1 dashboard configuration into the
// meta-dashboard security layer. A nil result means the layer is inactive and
// the official dashboard behavior is preserved exactly.
func newDashboardLayer(cfg *v1.DashboardConfig) (*metadashboard.Dashboard, error) {
	if cfg == nil {
		return nil, nil
	}

	c := metadashboard.Config{
		AuthMode:     metadashboard.AuthMode(cfg.Auth.Mode),
		Username:     cfg.Auth.Username,
		Password:     cfg.Auth.Password,
		BasePath:     cfg.BasePath,
		SecureCookie: cfg.Auth.Session.SecureCookie,
		Session: metadashboard.SessionConfig{
			IdleTimeout:     cfg.Auth.Session.IdleTimeout.Duration,
			AbsoluteTimeout: cfg.Auth.Session.AbsoluteTimeout.Duration,
		},
		Challenge: metadashboard.ChallengeConfig{
			Type: metadashboard.ChallengeType(cfg.Challenge.Type),
			TTL:  5 * time.Minute,
			Turnstile: metadashboard.TurnstileConfig{
				SecretKey: cfg.Challenge.Turnstile.SecretKey,
				SiteKey:   cfg.Challenge.Turnstile.SiteKey,
				Hostname:  cfg.Challenge.Turnstile.Hostname,
				Action:    cfg.Challenge.Turnstile.Action,
				Timeout:   cfg.Challenge.Turnstile.Timeout.Duration,
			},
		},
		RateLimit: metadashboard.RateLimitConfig{
			Window:             cfg.RateLimit.Window.Duration,
			MaxTrackedIPs:      cfg.RateLimit.MaxTrackedIPs,
			MaxTrackedAccounts: cfg.RateLimit.MaxTrackedAccounts,
			BanDir:             cfg.RateLimit.BanDir,
			FailClosedLockout:  cfg.RateLimit.FailClosedLockout.Duration,
		},
		WAF: metadashboard.WAFConfig{
			Mode:         metawaf.Mode(cfg.WAF.Mode),
			MaxBodyBytes: cfg.WAF.MaxBodyBytes,
		},
		TrustedProxy: metadashboard.TrustedProxyConfig{
			Mode:         metatrustedproxy.Mode(cfg.TrustedProxy.Mode),
			TrustedIPs:   cfg.TrustedProxy.TrustedIPs,
			TrustedCIDRs: cfg.TrustedProxy.TrustedCIDRs,
		},
	}

	for _, t := range cfg.RateLimit.Thresholds {
		c.RateLimit.Thresholds = append(c.RateLimit.Thresholds, metadashboard.Threshold{
			Failures: t.Failures,
			Lockout:  t.Lockout.Duration,
		})
	}

	return metadashboard.New(c, metafrps.FS())
}
