// Copyright 2026 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package validation

import (
	"fmt"
	"net"
	"slices"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

var (
	supportedDashboardAuthModes = []v1.DashboardAuthMode{
		v1.DashboardAuthDisabled,
		v1.DashboardAuthBasic,
		v1.DashboardAuthWeb,
	}
	supportedDashboardChallengeTypes = []v1.DashboardChallengeType{
		v1.DashboardChallengeDisabled,
		v1.DashboardChallengeCaptcha,
		v1.DashboardChallengeTurnstile,
	}
	supportedDashboardWAFModes = []v1.DashboardWAFMode{
		v1.DashboardWAFDisabled,
		v1.DashboardWAFMonitor,
		v1.DashboardWAFProtect,
	}
	supportedDashboardTrustedProxyModes = []v1.DashboardTrustedProxyMode{
		v1.DashboardProxyDisabled,
		v1.DashboardProxyStandard,
		v1.DashboardProxyCloudflare,
	}
)

// validateDashboardConfig validates the additive frp.meta dashboard security
// configuration. It is invoked for frps only; frpc's web server is unaffected.
func validateDashboardConfig(c *v1.DashboardConfig) error {
	if c == nil {
		return nil
	}

	if c.Auth.Mode != "" && !slices.Contains(supportedDashboardAuthModes, c.Auth.Mode) {
		return fmt.Errorf("webServer.dashboard.auth.mode must be one of %v", supportedDashboardAuthModes)
	}

	if c.Auth.Mode == v1.DashboardAuthWeb {
		if c.Auth.Password == "" {
			return fmt.Errorf("webServer.dashboard.auth.password must be set when webServer.dashboard.auth.mode is web")
		}
		if c.Auth.Session.IdleTimeout.Duration < 0 {
			return fmt.Errorf("webServer.dashboard.auth.session.idleTimeout must not be negative")
		}
		if c.Auth.Session.AbsoluteTimeout.Duration < 0 {
			return fmt.Errorf("webServer.dashboard.auth.session.absoluteTimeout must not be negative")
		}
	}

	if c.Challenge.Type != "" && !slices.Contains(supportedDashboardChallengeTypes, c.Challenge.Type) {
		return fmt.Errorf("webServer.dashboard.challenge.type must be one of %v", supportedDashboardChallengeTypes)
	}
	if c.Challenge.Type == v1.DashboardChallengeTurnstile {
		if c.Challenge.Turnstile.SecretKey == "" {
			return fmt.Errorf("webServer.dashboard.challenge.turnstile.secretKey must be set when challenge.type is turnstile")
		}
		if c.Challenge.Turnstile.SiteKey == "" {
			return fmt.Errorf("webServer.dashboard.challenge.turnstile.siteKey must be set when challenge.type is turnstile")
		}
		if c.Challenge.Turnstile.Timeout.Duration < 0 {
			return fmt.Errorf("webServer.dashboard.challenge.turnstile.timeout must not be negative")
		}
	}

	if c.WAF.Mode != "" && !slices.Contains(supportedDashboardWAFModes, c.WAF.Mode) {
		return fmt.Errorf("webServer.dashboard.waf.mode must be one of %v", supportedDashboardWAFModes)
	}
	if c.WAF.MaxBodyBytes < 0 {
		return fmt.Errorf("webServer.dashboard.waf.maxBodyBytes must be non-negative")
	}

	if c.TrustedProxy.Mode != "" && !slices.Contains(supportedDashboardTrustedProxyModes, c.TrustedProxy.Mode) {
		return fmt.Errorf("webServer.dashboard.trustedProxy.mode must be one of %v", supportedDashboardTrustedProxyModes)
	}
	for _, cidr := range c.TrustedProxy.TrustedCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("webServer.dashboard.trustedProxy.trustedCIDRs contains invalid CIDR %q: %v", cidr, err)
		}
	}
	for _, ip := range c.TrustedProxy.TrustedIPs {
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("webServer.dashboard.trustedProxy.trustedIPs contains invalid IP %q", ip)
		}
	}

	// Progressive lockout thresholds must be positive and monotonic.
	prevFailures := 0
	for i, t := range c.RateLimit.Thresholds {
		if t.Failures <= 0 {
			return fmt.Errorf("webServer.dashboard.rateLimit.thresholds[%d].failures must be positive", i)
		}
		if t.Lockout.Duration <= 0 {
			return fmt.Errorf("webServer.dashboard.rateLimit.thresholds[%d].lockout must be positive", i)
		}
		if t.Failures <= prevFailures {
			return fmt.Errorf("webServer.dashboard.rateLimit.thresholds[%d].failures must be strictly increasing", i)
		}
		prevFailures = t.Failures
	}
	if c.RateLimit.Window.Duration < 0 {
		return fmt.Errorf("webServer.dashboard.rateLimit.window must not be negative")
	}
	if c.RateLimit.FailClosedLockout.Duration < 0 {
		return fmt.Errorf("webServer.dashboard.rateLimit.failClosedLockout must not be negative")
	}
	if c.RateLimit.MaxTrackedIPs < 0 || c.RateLimit.MaxTrackedAccounts < 0 {
		return fmt.Errorf("webServer.dashboard.rateLimit.maxTrackedIPs and maxTrackedAccounts must be non-negative")
	}
	if c.RateLimit.MaxTrackedIPs > 0 && c.RateLimit.MaxTrackedIPs < 100 {
		return fmt.Errorf("webServer.dashboard.rateLimit.maxTrackedIPs must be at least 100 when set")
	}
	if c.RateLimit.MaxTrackedAccounts > 0 && c.RateLimit.MaxTrackedAccounts < 10 {
		return fmt.Errorf("webServer.dashboard.rateLimit.maxTrackedAccounts must be at least 10 when set")
	}

	return nil
}
