package metadashboard

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"time"

	metaauth "github.com/fatedier/frp/pkg/meta-auth"
	metacaptcha "github.com/fatedier/frp/pkg/meta-captcha"
	metawaf "github.com/fatedier/frp/pkg/meta-waf"
)

type loginRequest struct {
	Username        string `json:"username"`
	Password        string `json:"password"`
	ChallengeID     string `json:"challengeId"`
	ChallengeAnswer string `json:"challengeAnswer"`
	TurnstileToken  string `json:"turnstileToken"`
}

type loginResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
}

type challengeResponse struct {
	Type        string `json:"type"`
	ChallengeID string `json:"challengeId,omitempty"`
	Question    string `json:"question,omitempty"`
	SiteKey     string `json:"siteKey,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// handleLoginPage serves the embedded login HTML.
func (d *Dashboard) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	data, err := fs.ReadFile(d.assets, "login/index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	html := strings.ReplaceAll(string(data), "__ASSETS__", d.joinPath("/meta/assets"))
	html = strings.ReplaceAll(html, "__BASE_PATH__", d.basePath)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	d.setLoginCSP(w)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(html))
}

// setLoginCSP applies a strict Content-Security-Policy for the login page,
// which is fully under frp.meta control.
func (d *Dashboard) setLoginCSP(w http.ResponseWriter) {
	scriptSrc := "'self'"
	frameSrc := "'none'"
	if d.cfg.Challenge.Type == ChallengeTurnstile {
		scriptSrc += " https://challenges.cloudflare.com"
		frameSrc = "https://challenges.cloudflare.com"
	}
	policy := "default-src 'none'; script-src " + scriptSrc + "; style-src 'self'; " +
		"img-src 'self' data:; connect-src 'self'; frame-src " + frameSrc + "; " +
		"frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	w.Header().Set("Content-Security-Policy", policy)
}

// handleChallenge issues a human-verification challenge.
func (d *Dashboard) handleChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	clientIP := clientIPFrom(r)
	if !d.challengeLim.Allow(clientIP) {
		d.events.record(SecurityEvent{Type: EventIPRateLimit, ClientIP: clientIP, Detail: "challenge issuance rate limit"})
		writeJSON(w, http.StatusTooManyRequests, loginResponse{Code: http.StatusTooManyRequests, Msg: "too many requests"})
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	switch d.cfg.Challenge.Type {
	case ChallengeCaptcha:
		id, question, err := d.builtin.NewChallenge()
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, loginResponse{Code: http.StatusServiceUnavailable, Msg: "challenge unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, challengeResponse{Type: "captcha", ChallengeID: id, Question: question})
	case ChallengeTurnstile:
		writeJSON(w, http.StatusOK, challengeResponse{Type: "turnstile", SiteKey: d.cfg.Challenge.Turnstile.SiteKey})
	default:
		writeJSON(w, http.StatusOK, challengeResponse{Type: "disabled"})
	}
}

// handleLogin processes a web-login attempt. It is rate-limited and, when
// configured, protected by human verification. All failure messages are
// intentionally generic to avoid revealing whether an account exists.
func (d *Dashboard) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	clientIP := clientIPFrom(r)
	w.Header().Set("Cache-Control", "no-store")

	// Global security-storage gate: when the persistent ban store is degraded
	// or awaiting recovery, all dashboard logins are rejected (bounded and
	// independent of the request source IP).
	if blocked, _, reason := d.loginGate(time.Now()); blocked {
		d.events.record(SecurityEvent{Type: EventLoginBlocked, ClientIP: clientIP, Detail: reason})
		writeJSON(w, http.StatusServiceUnavailable, loginResponse{Code: http.StatusServiceUnavailable, Msg: "service temporarily unavailable"})
		return
	}

	// Progressive IP lockout is checked before any expensive work.
	if remaining := d.loginTracker.LockRemaining("ip", clientIP); remaining > 0 {
		d.events.record(SecurityEvent{Type: EventIPRateLimit, ClientIP: clientIP, Detail: "login IP locked"})
		writeJSON(w, http.StatusTooManyRequests, loginResponse{Code: http.StatusTooManyRequests, Msg: "too many failed attempts, try again later"})
		return
	}

	var req loginRequest
	body, err := io.ReadAll(io.LimitReader(r.Body, d.maxBodyBytes()))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, loginResponse{Code: http.StatusBadRequest, Msg: "invalid request"})
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, loginResponse{Code: http.StatusBadRequest, Msg: "invalid request"})
		return
	}

	// Human verification, when enabled.
	switch d.cfg.Challenge.Type {
	case ChallengeCaptcha:
		err := d.challenge.Verify(r.Context(), metacaptcha.ChallengeRequest{
			Token:    req.ChallengeID,
			Answer:   req.ChallengeAnswer,
			ClientIP: clientIP,
		})
		if err != nil {
			d.loginTracker.RecordFailure("captcha", clientIP)
			d.events.record(SecurityEvent{Type: EventCaptchaFailure, ClientIP: clientIP, Account: req.Username, Detail: err.Error()})
			writeJSON(w, http.StatusBadRequest, loginResponse{Code: http.StatusBadRequest, Msg: "challenge failed"})
			return
		}
	case ChallengeTurnstile:
		err := d.challenge.Verify(r.Context(), metacaptcha.ChallengeRequest{
			Token:    req.TurnstileToken,
			ClientIP: clientIP,
		})
		if err != nil {
			d.loginTracker.RecordFailure("turnstile", clientIP)
			d.events.record(SecurityEvent{Type: EventTurnstileFailure, ClientIP: clientIP, Account: req.Username, Detail: err.Error()})
			writeJSON(w, http.StatusBadRequest, loginResponse{Code: http.StatusBadRequest, Msg: "challenge failed"})
			return
		}
	}

	// Credential check. The password hash is always verified (constant work)
	// and the username is compared in constant time so the response does not
	// reveal which field was wrong.
	usernameOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(d.cfg.Username)) == 1
	passwordOK, err := metaauth.VerifyPassword(req.Password, d.passwordHash)
	if err != nil {
		passwordOK = false
	}
	if !usernameOK || !passwordOK {
		lockFor := d.loginTracker.RecordFailure("ip", clientIP)
		d.loginTracker.RecordFailure("account", req.Username)
		d.events.record(SecurityEvent{Type: EventLoginFailure, ClientIP: clientIP, Account: req.Username, Detail: "invalid credentials"})
		if lockFor > 0 {
			d.events.record(SecurityEvent{Type: EventIPRateLimit, ClientIP: clientIP, Account: req.Username, Detail: "login IP locked after repeated failures"})
		}
		writeJSON(w, http.StatusUnauthorized, loginResponse{Code: http.StatusUnauthorized, Msg: "invalid username or password"})
		return
	}

	// Success: clear failure state, mint a fresh session (session ID rotation
	// against fixation), and set the cookie.
	d.loginTracker.Reset("ip", clientIP)
	d.loginTracker.Reset("captcha", clientIP)
	d.loginTracker.Reset("turnstile", clientIP)

	sess, err := d.sessions.New(req.Username)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, loginResponse{Code: http.StatusInternalServerError, Msg: "session error"})
		return
	}
	d.setSessionCookie(w, sess.ID, int(d.cfg.Session.AbsoluteTimeout/time.Second))
	d.events.record(SecurityEvent{Type: EventLoginSuccess, ClientIP: clientIP, Account: req.Username})
	writeJSON(w, http.StatusOK, loginResponse{Code: 0, Msg: "ok"})
}

// handleLogout destroys the session and clears the cookie.
func (d *Dashboard) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(CookieName); err == nil && c.Value != "" {
		d.sessions.Delete(c.Value)
	}
	d.setSessionCookie(w, "", -1)
	http.Redirect(w, r, d.joinPath(loginPagePath), http.StatusFound)
}

// handleAsset serves a static asset from the embedded meta-frps tree.
func (d *Dashboard) handleAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, d.joinPath(assetPrefixPath))
	if name == "" || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(d.assets, "assets/"+name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", http.DetectContentType(data))
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (d *Dashboard) setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    value,
		Path:     d.basePath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   d.cfg.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

func (d *Dashboard) maxBodyBytes() int64 {
	if d.cfg.WAF.MaxBodyBytes > 0 {
		return d.cfg.WAF.MaxBodyBytes
	}
	return metawaf.DefaultMaxBodyBytes
}

// loginGate reports whether the dashboard login endpoint should be rejected
// because the persistent ban store is degraded or awaiting recovery.
func (d *Dashboard) loginGate(now time.Time) (bool, time.Time, string) {
	if d.banStore == nil {
		return false, time.Time{}, ""
	}
	return d.banStore.LoginGate(now)
}
