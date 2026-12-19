package validation

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/config/types"
	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func mustDuration(t *testing.T, s string) types.Duration {
	t.Helper()
	var d types.Duration
	require.NoError(t, d.UnmarshalString(s))
	return d
}

func TestValidateDashboardConfigWebRequiresPassword(t *testing.T) {
	cfg := &v1.ServerConfig{WebServer: v1.WebServerConfig{
		Dashboard: v1.DashboardConfig{Auth: v1.DashboardAuthConfig{Mode: v1.DashboardAuthWeb}},
	}}
	require.NoError(t, cfg.Complete())
	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.ErrorContains(t, err, "dashboard.auth.password")
}

func TestValidateDashboardConfigWebOK(t *testing.T) {
	cfg := &v1.ServerConfig{WebServer: v1.WebServerConfig{
		Dashboard: v1.DashboardConfig{
			Auth: v1.DashboardAuthConfig{Mode: v1.DashboardAuthWeb, Username: "admin", Password: "secret"},
		},
	}}
	require.NoError(t, cfg.Complete())
	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.NoError(t, err)
}

func TestValidateDashboardConfigInvalidMode(t *testing.T) {
	cfg := &v1.ServerConfig{WebServer: v1.WebServerConfig{
		Dashboard: v1.DashboardConfig{Auth: v1.DashboardAuthConfig{Mode: "bogus"}},
	}}
	require.NoError(t, cfg.Complete())
	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.ErrorContains(t, err, "dashboard.auth.mode")
}

func TestValidateDashboardConfigTurnstileRequiresKeys(t *testing.T) {
	cfg := &v1.ServerConfig{WebServer: v1.WebServerConfig{
		Dashboard: v1.DashboardConfig{
			Challenge: v1.DashboardChallengeConfig{Type: v1.DashboardChallengeTurnstile},
		},
	}}
	require.NoError(t, cfg.Complete())
	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.ErrorContains(t, err, "turnstile.secretKey")
}

func TestValidateDashboardConfigTurnstileOK(t *testing.T) {
	cfg := &v1.ServerConfig{WebServer: v1.WebServerConfig{
		Dashboard: v1.DashboardConfig{
			Challenge: v1.DashboardChallengeConfig{
				Type:      v1.DashboardChallengeTurnstile,
				Turnstile: v1.DashboardTurnstileConfig{SecretKey: "s", SiteKey: "k"},
			},
		},
	}}
	require.NoError(t, cfg.Complete())
	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.NoError(t, err)
}

func TestValidateDashboardConfigInvalidTrustedCIDR(t *testing.T) {
	cfg := &v1.ServerConfig{WebServer: v1.WebServerConfig{
		Dashboard: v1.DashboardConfig{
			TrustedProxy: v1.DashboardTrustedProxyConfig{
				Mode:         v1.DashboardProxyStandard,
				TrustedCIDRs: []string{"not-a-cidr"},
			},
		},
	}}
	require.NoError(t, cfg.Complete())
	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.ErrorContains(t, err, "trustedCIDRs")
}

func TestValidateDashboardConfigThresholdsMustIncrease(t *testing.T) {
	cfg := &v1.ServerConfig{WebServer: v1.WebServerConfig{
		Dashboard: v1.DashboardConfig{
			RateLimit: v1.DashboardRateLimitConfig{
				Thresholds: []v1.DashboardRateLimitThreshold{
					{Failures: 10, Lockout: mustDuration(t, "1h")},
					{Failures: 5, Lockout: mustDuration(t, "15m")},
				},
			},
		},
	}}
	require.NoError(t, cfg.Complete())
	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.ErrorContains(t, err, "strictly increasing")
}
