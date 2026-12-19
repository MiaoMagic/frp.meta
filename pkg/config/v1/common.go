// Copyright 2023 The frp Authors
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

package v1

import (
	"maps"

	"github.com/fatedier/frp/pkg/config/types"
	"github.com/fatedier/frp/pkg/util/util"
)

type AuthScope string

const (
	AuthScopeHeartBeats   AuthScope = "HeartBeats"
	AuthScopeNewWorkConns AuthScope = "NewWorkConns"
)

type AuthMethod string

const (
	AuthMethodToken AuthMethod = "token"
	AuthMethodOIDC  AuthMethod = "oidc"
)

// QUIC protocol options
type QUICOptions struct {
	KeepalivePeriod    int `json:"keepalivePeriod,omitempty"`
	MaxIdleTimeout     int `json:"maxIdleTimeout,omitempty"`
	MaxIncomingStreams int `json:"maxIncomingStreams,omitempty"`
}

func (c *QUICOptions) Complete() {
	c.KeepalivePeriod = util.EmptyOr(c.KeepalivePeriod, 10)
	c.MaxIdleTimeout = util.EmptyOr(c.MaxIdleTimeout, 30)
	c.MaxIncomingStreams = util.EmptyOr(c.MaxIncomingStreams, 100000)
}

type WebServerConfig struct {
	// This is the network address to bind on for serving the web interface and API.
	// By default, this value is "127.0.0.1".
	Addr string `json:"addr,omitempty"`
	// Port specifies the port for the web server to listen on. If this
	// value is 0, the admin server will not be started.
	Port int `json:"port,omitempty"`
	// User specifies the username that the web server will use for login.
	User string `json:"user,omitempty"`
	// Password specifies the password that the admin server will use for login.
	Password string `json:"password,omitempty"`
	// AssetsDir specifies the local directory that the admin server will load
	// resources from. If this value is "", assets will be loaded from the
	// bundled executable using embed package.
	AssetsDir string `json:"assetsDir,omitempty"`
	// Enable golang pprof handlers.
	PprofEnable bool `json:"pprofEnable,omitempty"`
	// Dashboard configures the frp.meta web-login security layer. Empty values
	// preserve official FRP behavior.
	Dashboard DashboardConfig `json:"dashboard,omitempty"`
	// Enable TLS if TLSConfig is not nil.
	TLS *TLSConfig `json:"tls,omitempty"`
}

func (c *WebServerConfig) Complete() {
	c.Addr = util.EmptyOr(c.Addr, "127.0.0.1")
	c.Dashboard.Complete()
}

// DashboardAuthMode selects the authentication strategy for the frps dashboard.
type DashboardAuthMode string

const (
	// DashboardAuthDisabled preserves the official unauthenticated dashboard.
	DashboardAuthDisabled DashboardAuthMode = "disabled"
	// DashboardAuthBasic uses the official HTTP Basic Auth (webServer.user/password).
	DashboardAuthBasic DashboardAuthMode = "basic"
	// DashboardAuthWeb enables the frp.meta web login flow.
	DashboardAuthWeb DashboardAuthMode = "web"
)

// DashboardChallengeType selects the human-verification provider for web login.
type DashboardChallengeType string

const (
	DashboardChallengeDisabled  DashboardChallengeType = "disabled"
	DashboardChallengeCaptcha   DashboardChallengeType = "captcha"
	DashboardChallengeTurnstile DashboardChallengeType = "turnstile"
)

// DashboardWAFMode selects the web application firewall behavior.
type DashboardWAFMode string

const (
	DashboardWAFDisabled DashboardWAFMode = "disabled"
	DashboardWAFMonitor  DashboardWAFMode = "monitor"
	DashboardWAFProtect  DashboardWAFMode = "protect"
)

// DashboardTrustedProxyMode selects how forwarded client IP headers are handled.
type DashboardTrustedProxyMode string

const (
	DashboardProxyDisabled   DashboardTrustedProxyMode = "disabled"
	DashboardProxyStandard   DashboardTrustedProxyMode = "standard"
	DashboardProxyCloudflare DashboardTrustedProxyMode = "cloudflare"
)

// DashboardConfig configures the frp.meta dashboard security layer. All fields
// are additive; an empty value preserves official FRP v0.72.1 behavior.
type DashboardConfig struct {
	// Auth configures authentication mode and credentials.
	Auth DashboardAuthConfig `json:"auth,omitempty"`
	// Challenge configures human verification (CAPTCHA / Turnstile).
	Challenge DashboardChallengeConfig `json:"challenge,omitempty"`
	// RateLimit configures login rate limiting and progressive lockout.
	RateLimit DashboardRateLimitConfig `json:"rateLimit,omitempty"`
	// WAF configures the web application firewall.
	WAF DashboardWAFConfig `json:"waf,omitempty"`
	// TrustedProxy configures trusted proxy / Cloudflare client IP resolution.
	TrustedProxy DashboardTrustedProxyConfig `json:"trustedProxy,omitempty"`
	// BasePath is the URL prefix the dashboard is served under. It drives the
	// session cookie Path and login redirect targets. Defaults to "/".
	BasePath string `json:"basePath,omitempty"`
}

func (c *DashboardConfig) Complete() {
	if c.Auth.Mode == "" {
		c.Auth.Mode = DashboardAuthDisabled
	}
	if c.Challenge.Type == "" {
		c.Challenge.Type = DashboardChallengeDisabled
	}
	if c.WAF.Mode == "" {
		c.WAF.Mode = DashboardWAFDisabled
	}
	if c.TrustedProxy.Mode == "" {
		c.TrustedProxy.Mode = DashboardProxyDisabled
	}
	if c.Auth.Session.IdleTimeout.Duration == 0 {
		_ = c.Auth.Session.IdleTimeout.UnmarshalString("30m")
	}
	if c.Auth.Session.AbsoluteTimeout.Duration == 0 {
		_ = c.Auth.Session.AbsoluteTimeout.UnmarshalString("12h")
	}
	if c.Challenge.Turnstile.Timeout.Duration == 0 {
		_ = c.Challenge.Turnstile.Timeout.UnmarshalString("5s")
	}
	if c.RateLimit.Window.Duration == 0 {
		_ = c.RateLimit.Window.UnmarshalString("10m")
	}
	if c.RateLimit.FailClosedLockout.Duration == 0 {
		_ = c.RateLimit.FailClosedLockout.UnmarshalString("15m")
	}
}

// DashboardAuthConfig holds web-login credentials and session policy.
type DashboardAuthConfig struct {
	// Mode selects the authentication strategy.
	Mode DashboardAuthMode `json:"mode,omitempty"`
	// Username is the single administrator username for web mode.
	Username string `json:"username,omitempty"`
	// Password is the plaintext administrator password for web mode. It is read
	// once at startup, hashed with Argon2id, and never retained in plaintext.
	Password string `json:"password,omitempty"`
	// Session configures the in-memory session store.
	Session DashboardSessionConfig `json:"session,omitempty"`
}

// DashboardSessionConfig configures the web-login session lifecycle.
type DashboardSessionConfig struct {
	// IdleTimeout is the maximum time a session may be idle. Default 30m.
	IdleTimeout types.Duration `json:"idleTimeout,omitempty"`
	// AbsoluteTimeout is the maximum total session lifetime. Default 12h.
	AbsoluteTimeout types.Duration `json:"absoluteTimeout,omitempty"`
	// SecureCookie sets the Secure attribute on the session cookie. It should be
	// true when the dashboard is served over HTTPS.
	SecureCookie bool `json:"secureCookie,omitempty"`
}

// DashboardChallengeConfig configures human verification.
type DashboardChallengeConfig struct {
	// Type selects disabled, captcha, or turnstile.
	Type DashboardChallengeType `json:"type,omitempty"`
	// Turnstile configures Cloudflare Turnstile (used when Type is turnstile).
	Turnstile DashboardTurnstileConfig `json:"turnstile,omitempty"`
}

// DashboardTurnstileConfig configures Cloudflare Turnstile server-side
// verification. The secret key only ever lives server-side.
type DashboardTurnstileConfig struct {
	// SecretKey is the Cloudflare Turnstile secret key. Never sent to clients.
	SecretKey string `json:"secretKey,omitempty"`
	// SiteKey is the public site key rendered by the login page.
	SiteKey string `json:"siteKey,omitempty"`
	// Hostname optionally restricts accepted tokens to this hostname.
	Hostname string `json:"hostname,omitempty"`
	// Action optionally restricts accepted tokens to this action.
	Action string `json:"action,omitempty"`
	// Timeout is the siteverify request timeout. Default 5s.
	Timeout types.Duration `json:"timeout,omitempty"`
}

// DashboardRateLimitConfig configures login failure counting and lockout.
type DashboardRateLimitConfig struct {
	// Thresholds maps cumulative failures to lockout durations. Defaults to
	// 5->15m, 10->1h, 20->24h.
	Thresholds []DashboardRateLimitThreshold `json:"thresholds,omitempty"`
	// Window is the period over which failures are counted. Default 10m.
	Window types.Duration `json:"window,omitempty"`
	// MaxTrackedIPs bounds the in-memory IP tracker.
	MaxTrackedIPs int `json:"maxTrackedIPs,omitempty"`
	// MaxTrackedAccounts bounds the in-memory account tracker.
	MaxTrackedAccounts int `json:"maxTrackedAccounts,omitempty"`
	// BanDir enables persistent fail-closed ban storage under this directory.
	// Empty disables persistence (in-memory only).
	BanDir string `json:"banDir,omitempty"`
	// FailClosedLockout is the ban duration applied to a fail-closed source.
	// Default 15m.
	FailClosedLockout types.Duration `json:"failClosedLockout,omitempty"`
}

// DashboardRateLimitThreshold is a single progressive-lockout step.
type DashboardRateLimitThreshold struct {
	// Failures is the cumulative failure count that triggers this lockout.
	Failures int `json:"failures,omitempty"`
	// Lockout is the duration the key is locked once Failures is reached.
	Lockout types.Duration `json:"lockout,omitempty"`
}

// DashboardWAFConfig configures the web application firewall.
type DashboardWAFConfig struct {
	// Mode selects disabled, monitor, or protect.
	Mode DashboardWAFMode `json:"mode,omitempty"`
	// MaxBodyBytes limits the request body size inspected/forwarded. 0 means
	// the default of 1 MiB.
	MaxBodyBytes int64 `json:"maxBodyBytes,omitempty"`
}

// DashboardTrustedProxyConfig configures trusted proxy client IP resolution.
type DashboardTrustedProxyConfig struct {
	// Mode selects disabled, standard, or cloudflare.
	Mode DashboardTrustedProxyMode `json:"mode,omitempty"`
	// TrustedIPs lists trusted proxy addresses (exact match).
	TrustedIPs []string `json:"trustedIPs,omitempty"`
	// TrustedCIDRs lists trusted proxy networks in CIDR notation.
	TrustedCIDRs []string `json:"trustedCIDRs,omitempty"`
}

// MetricsServerConfig configures a separate listener for health checks, metrics
// (frps only), and optional pprof handlers. It does not serve the web interface.
type MetricsServerConfig struct {
	// Addr defaults to "127.0.0.1".
	Addr string `json:"addr,omitempty"`
	// Port disables the listener when set to 0.
	Port int `json:"port,omitempty"`
	// User and Password protect metrics and pprof; health checks remain anonymous.
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
	// PprofEnable explicitly enables profiling, excluding cmdline.
	PprofEnable bool `json:"pprofEnable,omitempty"`
	// Enable TLS if TLS is not nil.
	TLS *TLSConfig `json:"tls,omitempty"`
}

func (c *MetricsServerConfig) Complete() {
	c.Addr = util.EmptyOr(c.Addr, "127.0.0.1")
}

type TLSConfig struct {
	// CertFile specifies the path of the cert file that client will load.
	CertFile string `json:"certFile,omitempty"`
	// KeyFile specifies the path of the secret key file that client will load.
	KeyFile string `json:"keyFile,omitempty"`
	// TrustedCaFile specifies the path of the trusted ca file that will load.
	TrustedCaFile string `json:"trustedCaFile,omitempty"`
	// UseSystemCa enables server certificate verification using system CAs.
	// If TrustedCaFile is also set, its certificates are added to the system CA pool.
	// Only supported in frpc's transport.tls. With neither trust source, frpc skips verification.
	UseSystemCa bool `json:"useSystemCa,omitempty"`
	// ServerName specifies the custom server name of tls certificate. By
	// default, server name if same to ServerAddr.
	ServerName string `json:"serverName,omitempty"`
	// Material supplies TLS material from memory as an alternative to the
	// CertFile/KeyFile/TrustedCaFile paths. It is mutually exclusive with those
	// file fields and is never serialized to configuration files. The raw bytes
	// are owned by the caller and are never logged, snapshotted, or persisted.
	Material *TLSMaterial `json:"-"`
}

// TLSMaterial carries PEM-encoded TLS material supplied in memory. It supports
// CA roots, a client certificate chain, and the matching private key for mTLS.
// Fields are deliberately excluded from JSON/YAML/TOML serialization so private
// key material cannot leak through configuration, status, snapshots, or logs.
//
// Ownership: the raw bytes are owned by the caller. The frp runtime never
// mutates or persists them; it only parses them into crypto/tls structures. A
// shallow copy shares the underlying byte slices, so use Clone for a deep copy.
type TLSMaterial struct {
	// TrustedCA is one or more PEM-encoded CA certificates used to verify the
	// server certificate.
	TrustedCA []byte `json:"-"`
	// Certificate is a PEM-encoded certificate chain (leaf first).
	Certificate []byte `json:"-"`
	// PrivateKey is a PEM-encoded private key matching Certificate.
	PrivateKey []byte `json:"-"`
}

// Clone returns a deep copy of the material, copying the underlying byte slices
// so callers can mutate the copy without affecting the original (or vice versa).
func (m *TLSMaterial) Clone() *TLSMaterial {
	if m == nil {
		return nil
	}
	return &TLSMaterial{
		TrustedCA:   append([]byte(nil), m.TrustedCA...),
		Certificate: append([]byte(nil), m.Certificate...),
		PrivateKey:  append([]byte(nil), m.PrivateKey...),
	}
}

// NatTraversalConfig defines configuration options for NAT traversal
type NatTraversalConfig struct {
	// DisableAssistedAddrs disables the use of local network interfaces
	// for assisted connections during NAT traversal. When enabled,
	// only STUN-discovered public addresses will be used.
	DisableAssistedAddrs bool `json:"disableAssistedAddrs,omitempty"`
}

func (c *NatTraversalConfig) Clone() *NatTraversalConfig {
	if c == nil {
		return nil
	}
	out := *c
	return &out
}

type LogConfig struct {
	// This is destination where frp should write the logs.
	// If "console" is used, logs will be printed to stdout, otherwise,
	// logs will be written to the specified file.
	// By default, this value is "console".
	To string `json:"to,omitempty"`
	// Level specifies the minimum log level. Valid values are "trace",
	// "debug", "info", "warn", and "error". By default, this value is "info".
	Level string `json:"level,omitempty"`
	// MaxDays specifies the maximum number of days to store log information
	// before deletion.
	MaxDays int64 `json:"maxDays"`
	// DisablePrintColor disables log colors when log.to is "console".
	DisablePrintColor bool `json:"disablePrintColor,omitempty"`
}

func (c *LogConfig) Complete() {
	c.To = util.EmptyOr(c.To, "console")
	c.Level = util.EmptyOr(c.Level, "info")
	c.MaxDays = util.EmptyOr(c.MaxDays, 3)
}

type HTTPPluginOptions struct {
	Name      string   `json:"name"`
	Addr      string   `json:"addr"`
	Path      string   `json:"path"`
	Ops       []string `json:"ops"`
	TLSVerify bool     `json:"tlsVerify,omitempty"`
}

type HeaderOperations struct {
	Set map[string]string `json:"set,omitempty"`
}

func (o HeaderOperations) Clone() HeaderOperations {
	return HeaderOperations{
		Set: maps.Clone(o.Set),
	}
}

type HTTPHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
