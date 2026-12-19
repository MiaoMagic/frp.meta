package metadashboard

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	metasesion "github.com/fatedier/frp/pkg/meta-session"
	metawaf "github.com/fatedier/frp/pkg/meta-waf"
)

type clientIPKey struct{}

// clientIPFrom returns the client IP resolved by the trusted-proxy layer.
func clientIPFrom(r *http.Request) string {
	if v, ok := r.Context().Value(clientIPKey{}).(string); ok {
		return v
	}
	return ""
}

// Wrap returns the dashboard security entry handler. When the layer is
// inactive (non-web auth with WAF and trusted proxy disabled) it passes
// requests through unchanged. The middleware order is:
//
//	Trusted Proxy Resolver -> WAF -> Rate Limiter -> Authentication -> CSRF -> Original Dashboard
func (d *Dashboard) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := d.proxy.ClientIP(r)
		r = r.WithContext(context.WithValue(r.Context(), clientIPKey{}, clientIP))

		d.setSecurityHeaders(w, r)

		// Log forwarded headers arriving from an untrusted peer (they are
		// ignored for IP resolution, but the attempt is worth auditing).
		if d.hasForwardedHeaders(r) && !d.proxy.TrustedPeer(r) {
			d.events.record(SecurityEvent{
				Type:     EventUntrustedProxyHdr,
				ClientIP: d.proxy.RemoteAddr(r),
				Detail:   "forwarded headers from untrusted peer ignored",
			})
		}

		// WAF runs before authentication and rate limiting.
		if d.waf.Mode() != metawaf.ModeDisabled {
			findings := d.waf.Inspect(r)
			for _, f := range findings {
				d.events.record(SecurityEvent{Type: EventWAFDetection, ClientIP: clientIP, Detail: f.Rule + ": " + f.Message})
			}
			if d.waf.Mode() == metawaf.ModeProtect {
				// Oversized bodies are rejected explicitly with 413 and the
				// remaining body is drained (not handed to the dashboard).
				if metawaf.HasFinding(findings, metawaf.RuleOversizedRequest) {
					d.events.record(SecurityEvent{Type: EventWAFBlock, ClientIP: clientIP, Detail: "request body too large"})
					metawaf.DrainBody(r)
					http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
					return
				}
				if hasHighSeverity(findings) {
					d.events.record(SecurityEvent{Type: EventWAFBlock, ClientIP: clientIP, Detail: "request blocked by waf"})
					http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
					return
				}
			}
		}

		// Web-mode public routes and session protection.
		if d.isWeb {
			p := r.URL.Path
			switch {
			case p == d.joinPath(loginPagePath) || p == d.joinPath(loginPagePath)+"/":
				d.handleLoginPage(w, r)
				return
			case p == d.joinPath(loginAPIPath):
				d.handleLogin(w, r)
				return
			case p == d.joinPath(challengePath):
				d.handleChallenge(w, r)
				return
			case p == d.joinPath(logoutPath):
				d.handleLogout(w, r)
				return
			case strings.HasPrefix(p, d.joinPath(assetPrefixPath)):
				d.handleAsset(w, r)
				return
			}

			sess := d.authenticate(w, r)
			if sess == nil {
				d.deny(w, r)
				return
			}
			if !d.csrfOK(w, r) {
				d.events.record(SecurityEvent{
					Type:     EventCSRFFailure,
					ClientIP: clientIP,
					Account:  sess.Username,
					Detail:   r.Method + " " + r.URL.Path,
				})
				http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (d *Dashboard) setSecurityHeaders(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
}

func (d *Dashboard) hasForwardedHeaders(r *http.Request) bool {
	return r.Header.Get("X-Forwarded-For") != "" ||
		r.Header.Get("X-Forwarded-Proto") != "" ||
		r.Header.Get("Forwarded") != "" ||
		r.Header.Get("CF-Connecting-IP") != ""
}

// authenticate validates the session cookie and returns the session, or nil.
func (d *Dashboard) authenticate(_ http.ResponseWriter, r *http.Request) *metasesion.Session {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	sess, ok := d.sessions.Get(c.Value)
	if !ok {
		d.events.record(SecurityEvent{
			Type:     EventInvalidSession,
			ClientIP: clientIPFrom(r),
			Detail:   "unknown or expired session cookie",
		})
		return nil
	}
	return sess
}

// deny rejects an unauthenticated request: browsers are redirected to the login
// page, API and non-browser clients receive a JSON 401. There is no open
// redirect vector because the target is a fixed path.
func (d *Dashboard) deny(w http.ResponseWriter, r *http.Request) {
	if wantsHTML(r) {
		http.Redirect(w, r, d.joinPath(loginPagePath), http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"code":401,"msg":"unauthorized"}`))
}

func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// hasHighSeverity reports whether any finding is block-worthy in protect mode.
func hasHighSeverity(findings []metawaf.Finding) bool {
	for _, f := range findings {
		if f.Severity == metawaf.SeverityHigh {
			return true
		}
	}
	return false
}

// csrfOK enforces same-origin verification for state-changing methods. Combined
// with the SameSite=Lax session cookie, this blocks cross-site request forgery
// without requiring the official dashboard to send a custom header.
func (d *Dashboard) csrfOK(w http.ResponseWriter, r *http.Request) bool {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return true
	}

	source := r.Header.Get("Origin")
	if source == "" {
		source = r.Header.Get("Referer")
	}
	if source == "" {
		// No Origin/Referer: a non-browser client (e.g. curl) that has no
		// ambient cookie authority. Allow it to preserve API usability.
		return true
	}
	return d.sameOrigin(r, source)
}

// sameOrigin compares the request host/scheme with an Origin or Referer value.
func (d *Dashboard) sameOrigin(r *http.Request, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if !strings.EqualFold(u.Host, r.Host) {
		return false
	}
	scheme := "http"
	if r.TLS != nil || d.proxy.IsHTTPS(r) {
		scheme = "https"
	}
	if u.Scheme != "" && !strings.EqualFold(u.Scheme, scheme) {
		return false
	}
	return true
}
